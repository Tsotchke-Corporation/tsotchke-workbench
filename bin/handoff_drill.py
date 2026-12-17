#!/usr/bin/env python3
"""Tsotchke Model Handoff Drill (H0) — PyTorch CPU CLI.

Modes:
  --smoke               Run the built-in H0 CPU resume smoke fixture (3 warm-up + 3 matched steps + 5 negative controls).
  --inspect <ckpt.pt>   Inspect an external PyTorch checkpoint (weights_only=True) for Tier W / Tier S readiness:
                        detects missing optimizer/scheduler state, reports exact parameter shapes/dtypes/SHA-256 digests,
                        and flags exact byte-identical tensor aliases (potential tied weights).
  --json                Emit structured machine-readable JSON (for CI / Runnable Cards).
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import time

import torch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures"))
import h0_resume_smoke as smoke_mod


def inspect_checkpoint(ckpt_path):
    t0 = time.perf_counter()
    raw_bytes = open(ckpt_path, "rb").read()
    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    ck = torch.load(ckpt_path, map_location="cpu", weights_only=True)

    if isinstance(ck, dict) and "model" in ck and isinstance(ck["model"], dict):
        model_sd = ck["model"]
        has_optimizer = "optimizer" in ck and bool(ck["optimizer"])
        has_scheduler = "scheduler" in ck and bool(ck["scheduler"])
        has_ordered_params = "ordered_parameters" in ck and bool(ck["ordered_parameters"])
        has_cursor = "cursor" in ck
    elif isinstance(ck, dict) and "state_dict" in ck and isinstance(ck["state_dict"], dict):
        model_sd = ck["state_dict"]
        has_optimizer = "optimizer" in ck and bool(ck["optimizer"])
        has_scheduler = "scheduler" in ck and bool(ck["scheduler"])
        has_ordered_params = "ordered_parameters" in ck and bool(ck["ordered_parameters"])
        has_cursor = "cursor" in ck or "step" in ck or "epoch" in ck
    elif isinstance(ck, dict) and all(torch.is_tensor(v) for v in ck.values()):
        model_sd = ck
        has_optimizer = False
        has_scheduler = False
        has_ordered_params = False
        has_cursor = False
    else:
        raise ValueError("Unsupported checkpoint structure (expected dict with 'model'/'state_dict' or raw tensor state_dict)")

    tensors = {}
    by_digest = {}
    for name, val in model_sd.items():
        if not torch.is_tensor(val):
            continue
        dig = smoke_mod.tensor_digest(val)
        tensors[name] = {
            "dtype": str(val.dtype),
            "shape": list(val.shape),
            "sha256": dig,
        }
        by_digest.setdefault(dig, []).append(name)

    identical_payload_groups = [names for names in by_digest.values() if len(names) > 1]
    tier_w_ready = len(tensors) > 0
    tier_s_blockers = []
    if not has_optimizer:
        tier_s_blockers.append("missing_optimizer_state")
    if not has_scheduler:
        tier_s_blockers.append("missing_scheduler_state")
    if not has_ordered_params:
        tier_s_blockers.append("missing_ordered_parameter_names_for_optimizer_mapping")
    if not has_cursor:
        tier_s_blockers.append("missing_data_cursor")

    return {
        "schema": "tsotchke.handoff_drill.inspect.v1",
        "torchVersion": torch.__version__,
        "checkpointPath": os.path.basename(ckpt_path),
        "fileSha256": file_sha256,
        "fileBytes": len(raw_bytes),
        "tensorCount": len(tensors),
        "identicalPayloadGroups": identical_payload_groups,
        "hasOptimizerState": has_optimizer,
        "hasSchedulerState": has_scheduler,
        "hasOrderedParameterNames": has_ordered_params,
        "hasDataCursor": has_cursor,
        "tierWReady": tier_w_ready,
        "tierSReady": tier_w_ready and len(tier_s_blockers) == 0,
        "tierSBlockers": tier_s_blockers,
        "elapsedSec": round(time.perf_counter() - t0, 4),
        "honestScope": "Static CPU checkpoint inspection only; Tier S continuation still requires executing matched steps against authorized inputs.",
    }


def run_smoke():
    t0 = time.perf_counter()
    smoke_mod.main()
    return {
        "schema": "tsotchke.handoff_drill.smoke.v1",
        "status": "passed",
        "torchVersion": torch.__version__,
        "matchedContinuationSteps": 3,
        "negativeControls": [
            "weights_only_divergence",
            "split_tied_parameter",
            "swapped_optimizer_group_order",
            "changed_occurrence_id",
            "changed_input_same_id",
        ],
        "elapsedSec": round(time.perf_counter() - t0, 4),
    }


def main():
    parser = argparse.ArgumentParser(description="Tsotchke Model Handoff Drill (H0) CLI")
    parser.add_argument("--smoke", action="store_true", help="Run built-in H0 PyTorch CPU resume smoke suite")
    parser.add_argument("--inspect", metavar="CKPT", help="Inspect a PyTorch checkpoint for Tier W / Tier S readiness")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args()

    if not args.smoke and not args.inspect:
        parser.print_help()
        sys.exit(2)

    if args.smoke:
        if args.json:
            # Capture smoke_mod print so stdout stays pure JSON
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                res = run_smoke()
            res["summaryLine"] = buf.getvalue().strip()
            print(json.dumps(res, indent=2))
        else:
            run_smoke()
        return

    if args.inspect:
        res = inspect_checkpoint(args.inspect)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            status = "TIER S READY" if res["tierSReady"] else f"TIER W ONLY (Tier S blockers: {', '.join(res['tierSBlockers'])})"
            print(f"{status} | {res['tensorCount']} tensors | sha256={res['fileSha256'][:16]}... | {res['elapsedSec']}s")
        sys.exit(0 if res["tierWReady"] else 1)


if __name__ == "__main__":
    main()
