"""Public synthetic H0 acceptance fixture. CPU only. Do not load external checkpoints.
Run with a pinned PyTorch environment: python3 fixtures/h0_resume_smoke.py
This is neither a GeoRefine benchmark nor cross-runtime reproducibility evidence.
"""
import hashlib
import io
import struct
import sys
import time

import torch
from torch import nn

torch.set_num_threads(1)
torch.use_deterministic_algorithms(True)
DT = torch.float64


def bits(t):
    z = t.detach().cpu().contiguous().reshape(-1)
    return (str(t.dtype), tuple(t.shape), bytes(z.view(torch.uint8).tolist()))


def freeze(x):
    if torch.is_tensor(x):
        return ("tensor", bits(x))
    if isinstance(x, dict):
        return ("dict", tuple((k, freeze(v)) for k, v in x.items()))
    if isinstance(x, (tuple, list)):
        return (type(x).__name__, tuple(map(freeze, x)))
    if isinstance(x, float):
        return ("float", struct.pack(">d", x))
    return x


def tensor_digest(x):
    assert sys.byteorder == "little"
    dtype, shape, raw = bits(x)
    h = hashlib.sha256(b"h0-input-cpu-local-v1\x00")
    header = repr((dtype, shape)).encode("ascii")
    h.update(struct.pack(">I", len(header)))
    h.update(header)
    h.update(raw)
    return h.hexdigest()


class Toy(nn.Module):
    def __init__(self, broken_tie=False):
        super().__init__()
        self.shared = nn.Parameter(torch.tensor([.125, -.25], dtype=DT))
        self.twin = nn.Parameter(self.shared.detach().clone()) if broken_tie else self.shared
        self.bias_a = nn.Parameter(torch.tensor(.125, dtype=DT))
        self.bias_b = nn.Parameter(torch.tensor(.125, dtype=DT))

    def forward(self, x):
        return (x @ self.shared + self.bias_a,
                x.flip(-1) @ self.twin + self.bias_b)


def create(reverse_bias_order=False, broken_tie=False):
    m = Toy(broken_tie)
    biases = [m.bias_a, m.bias_b]
    if reverse_bias_order:
        biases.reverse()
    groups = [{"params": [m.shared], "lr": .01, "weight_decay": .01},
              {"params": biases, "lr": .02, "weight_decay": .03}]
    o = torch.optim.AdamW(groups, foreach=False, fused=False, weight_decay=.02)
    s = torch.optim.lr_scheduler.StepLR(o, step_size=1, gamma=.75)
    return m, o, s


def topology(m):
    return m.shared is m.twin and m.bias_a is not m.bias_b


def ties_in_optimizer(m, o):
    actual = [p for g in o.param_groups for p in g["params"]]
    return sum(p is m.shared for p in actual) == 1 and len({id(p) for p in actual}) == len(actual)


def names(m, o):
    mapping = {id(p): n for n, p in m.named_parameters()}
    return [[mapping[id(p)] for p in g["params"]] for g in o.param_groups]


def update(lane, i, changed_tensor=False, changed_id=False):
    m, o, s = lane
    x = torch.tensor([[i + 1., .5], [-1., i + .25]], dtype=DT)
    y = torch.tensor([[.25, -.5], [.75, .125]], dtype=DT)
    if changed_tensor:
        x[0, 0] += 1
    trace = (i + 100 + (1000 if changed_id else 0), tensor_digest(x), tensor_digest(y))
    o.zero_grad(set_to_none=True)
    a, b = m(x)
    loss = ((a - y[:, 0]).square() + 2 * (b - y[:, 1]).square()).mean()
    loss.backward()
    grads = freeze({n: p.grad for n, p in m.named_parameters()})
    o.step()
    s.step()
    assert topology(m) and ties_in_optimizer(m, o)
    return trace, freeze(loss), grads, freeze(m.state_dict()), freeze(o.state_dict()), freeze(s.state_dict())


def checkpoint(lane, next_id):
    m, o, s = lane
    b = io.BytesIO()
    torch.save({"model": m.state_dict(), "optimizer": o.state_dict(), "scheduler": s.state_dict(),
                "ordered_parameters": names(m, o), "cursor": next_id}, b)
    return b.getvalue()


def restore(blob, mode="exact"):
    m, o, s = lane = create(mode == "group_order", mode == "split_tie")
    ck = torch.load(io.BytesIO(blob), map_location="cpu", weights_only=True)
    assert set(ck["model"]) == set(m.state_dict())
    assert bits(ck["model"]["shared"]) == bits(ck["model"]["twin"]), "conflicting alias payloads"
    assert topology(m) and ties_in_optimizer(m, o), "split tied Parameter"
    m.load_state_dict(ck["model"], strict=True, assign=False)
    assert names(m, o) == ck["ordered_parameters"], "wrong ordered optimizer-role names"
    if mode != "weights_only":
        s.load_state_dict(ck["scheduler"])
        o.load_state_dict(ck["optimizer"])
    return lane, ck["cursor"]


def must_reject(blob, mode, expected):
    try:
        restore(blob, mode)
    except AssertionError as e:
        assert str(e) == expected, (mode, str(e))
    else:
        raise AssertionError(f"{mode}: unexpectedly accepted")


def main():
    if not __debug__:
        raise RuntimeError("Run without -O; assertions are required")
    t0 = time.perf_counter()
    a = create()
    assert topology(a[0]) and bits(a[0].bias_a) == bits(a[0].bias_b)
    for i in range(3):
        update(a, i)
    m, o, s = a
    assert len(o.state) == 3 and all(int(st["step"].item()) == 3 and torch.count_nonzero(st["exp_avg"]).item() > 0 for st in o.state.values())
    saved = freeze(m.state_dict()), freeze(o.state_dict()), freeze(s.state_dict())
    blob = checkpoint(a, 3)
    baseline = [update(a, i) for i in range(3, 6)]
    b, c = restore(blob)
    assert c == 3
    assert tuple(freeze(part.state_dict()) for part in b) == saved
    assert [update(b, i) for i in range(c, c + 3)] == baseline
    c0, i = restore(blob, "weights_only")
    q = update(c0, i)
    assert q[:3] == baseline[0][:3] and q[3:] != baseline[0][3:]
    must_reject(blob, "split_tie", "split tied Parameter")
    must_reject(blob, "group_order", "wrong ordered optimizer-role names")
    for cid, ct in ((True, False), (False, True)):
        bx, i = restore(blob)
        q = update(bx, i, changed_tensor=ct, changed_id=cid)
        assert q[0] != baseline[0][0]
        if cid:
            assert q[1:] == baseline[0][1:]
    print(f"PASS | torch {torch.__version__} | 3 matched steps + 5 negative controls | checks {time.perf_counter()-t0:.3f}s (excludes import)")


if __name__ == "__main__":
    main()
