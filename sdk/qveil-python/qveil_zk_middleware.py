"""
Q-Veil Zero-Knowledge Private AI Inference Middleware for Tsotchke Inference (api.tsotchke.ai/v1),
OpenAI-compatible inference servers, FastAPI/ASGI, and stdlib HTTP servers.

Capabilities:
  1. OpenAI-compatible `/v1/chat/completions` and `/v1/completions` admission & validation
  2. Zero-Knowledge RFC 9474 Blind Voucher verification (`X-QVeil-Voucher`) and
     Q-Veil PQ session pin validation (`X-QVeil-PQ-Session`)
  3. Strict header sanitization stripping client-identifying headers
     (`X-Forwarded-For`, `X-Real-IP`, `Cookie`, `User-Agent`, `Origin`, `Referer`, etc.)
  4. Deterministic BLAKE2b-256 SwarmDAG Merkle commitments (bit-exact with Go
     `qveil.BuildSwarmDAG`, 16 KiB chunks, CVE-2012-2459 domain separation) + SHA-256
     commitments and bit-exact Go/Node `PUCJobReceipt` (`JobClassInferenceVerify = 2`)
     digest & attestation headers (`X-QVeil-Input-Root`, `X-QVeil-Output-Root`,
     `X-QVeil-PUC-Receipt`) — NEVER logging raw user prompts or model responses!
  5. Uniform 256-byte RFC 8895 SSE comment padding (defeats encrypted token-length
     side-channel attacks).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import struct
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Iterable, Iterator, Mapping, Optional, Tuple

logger = logging.getLogger("qveil.zk_middleware")

SSE_PAD_BLOCK_SIZE = 256
SWARM_CHUNK_SIZE = 16 * 1024
PUC_JOB_CLASS_INFERENCE_VERIFY = 2
PUC_MIN_NONCE_BYTES = 16
PUC_MAX_NONCE_BYTES = 64
DEFAULT_MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_VOUCHER_RESPONSE_BYTES = 64 * 1024

OPENAI_INFERENCE_PATHS = frozenset({
    "/v1/chat/completions",
    "/v1/completions",
})

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

# Always stripped regardless of privacy mode (auth tokens, blind vouchers, spoofable internal flags).
ALWAYS_STRIPPED_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "x-qveil-voucher",
    "x-qveil-zk-verified",
    "x-qveil-puc-receipt",
    "x-qveil-input-root",
    "x-qveil-output-root",
})

# Client-identifying / tracking headers stripped when privacy_mode is enabled (default: True).
PRIVACY_STRIPPED_HEADERS = frozenset({
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "forwarded",
    "via",
    "cookie",
    "user-agent",
    "origin",
    "referer",
})

STRIPPED_HEADERS = ALWAYS_STRIPPED_HEADERS | PRIVACY_STRIPPED_HEADERS


@dataclass(frozen=True)
class VoucherVerifyResult:
    valid: bool
    epoch: str = ""
    nullifier_hash: str = ""
    error: str = ""


@dataclass(frozen=True)
class InferenceCommitments:
    input_root_hex: str
    output_root_hex: str
    input_sha256_hex: str
    output_sha256_hex: str
    input_bytes: int
    output_bytes: int


def verify_qveil_voucher(issuer_url: str, voucher_header_b64: str, timeout: float = 5.0) -> VoucherVerifyResult:
    """Verify & redeem a base64-encoded RFC 9474 AccessVoucher against qveil-issuer."""
    if not voucher_header_b64 or not voucher_header_b64.strip():
        return VoucherVerifyResult(valid=False, error="missing X-QVeil-Voucher header")
    try:
        raw_json = base64.b64decode(voucher_header_b64.strip(), validate=True)
        parsed = json.loads(raw_json.decode("utf-8"))
        if not isinstance(parsed, dict):
            return VoucherVerifyResult(valid=False, error="X-QVeil-Voucher payload must be a JSON object")
    except Exception as exc:
        return VoucherVerifyResult(valid=False, error=f"invalid X-QVeil-Voucher encoding: {exc}")

    url = issuer_url.rstrip("/") + "/v1/vouchers/verify"
    req = urllib.request.Request(
        url,
        data=raw_json,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_resp = resp.read(MAX_VOUCHER_RESPONSE_BYTES)
            body = json.loads(raw_resp.decode("utf-8"))
            if resp.status == 200 and body.get("valid") is True:
                return VoucherVerifyResult(
                    valid=True,
                    epoch=str(body.get("epoch", "")),
                    nullifier_hash=str(body.get("nullifierHash", "")),
                )
            return VoucherVerifyResult(valid=False, error="voucher rejected")
    except urllib.error.HTTPError as exc:
        msg = exc.read(MAX_VOUCHER_RESPONSE_BYTES).decode("utf-8", errors="replace").strip()
        return VoucherVerifyResult(valid=False, error=msg or f"HTTP {exc.code}")
    except Exception as exc:
        return VoucherVerifyResult(valid=False, error=f"issuer unreachable: {exc}")


def validate_pq_session_header(value: Optional[str]) -> Optional[str]:
    """Validate a Q-Veil PQ session/peer pin header (`<64-hex>` or `<64-hex>.qveil`).
    Returns normalized lowercase 64-hex ID, or None if invalid."""
    if not value or not isinstance(value, str):
        return None
    trimmed = value.strip().lower()
    if trimmed.endswith(".qveil"):
        trimmed = trimmed[:-6]
    if _HEX64_RE.match(trimmed):
        return trimmed
    return None


def sanitize_headers_for_zk_inference(
    headers: Mapping[str, str],
    privacy_mode: bool = True,
) -> Dict[str, str]:
    """Strip auth/voucher/spoofable headers and (when privacy_mode=True) all client-identifying
    HTTP headers before forwarding prompts to Tsotchke Inference or an OpenAI-compatible inference backend."""
    blocked = STRIPPED_HEADERS if privacy_mode else ALWAYS_STRIPPED_HEADERS
    out: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() not in blocked:
            out[k] = v
    out["X-QVeil-ZK-Verified"] = "true"
    return out


def pad_sse_chunk(event_line: str, block_size: int = SSE_PAD_BLOCK_SIZE) -> bytes:
    """Pad an SSE `data: ...` event to an exact multiple of block_size bytes using SSE comments.
    Strips embedded CR/LF characters to defeat SSE event-splitting injection attacks."""
    sanitized = event_line.rstrip("\r\n").replace("\r", " ").replace("\n", " ")
    base = sanitized + "\n"
    rem = (len(base.encode("utf-8")) + 3) % block_size
    pad_len = 0 if rem == 0 else (block_size - rem)
    return (base + ":" + ("0" * pad_len) + "\n\n").encode("utf-8")


def pad_sse_stream(lines: Iterable[str], block_size: int = SSE_PAD_BLOCK_SIZE) -> Iterator[bytes]:
    """Wrap a Tsotchke Inference OpenAI SSE generator so every emitted token chunk has uniform padded size."""
    for line in lines:
        if line.startswith("data:"):
            yield pad_sse_chunk(line, block_size=block_size)


def _blake2b_256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


def compute_swarm_merkle_root_blake2b(data: bytes, chunk_size: int = SWARM_CHUNK_SIZE) -> bytes:
    """Compute a CVE-2012-2459-hardened BLAKE2b-256 Merkle root matching Go `qveil.BuildSwarmDAG`
    bit-for-bit:
      - Leaf:        BLAKE2b-256(0x00 || chunk)
      - Pair node:   BLAKE2b-256(0x01 || left || right)
      - Odd promote: BLAKE2b-256(0x02 || only)
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        raise ValueError("merkle commitment requires non-empty bytes")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    raw = bytes(data)
    cur = [
        _blake2b_256(b"\x00" + raw[i : i + chunk_size])
        for i in range(0, len(raw), chunk_size)
    ]
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur), 2):
            if i + 1 < len(cur):
                nxt.append(_blake2b_256(b"\x01" + cur[i] + cur[i + 1]))
            else:
                nxt.append(_blake2b_256(b"\x02" + cur[i]))
        cur = nxt
    return cur[0]


def compute_sha256_commitment(data: bytes) -> str:
    """Compute a deterministic lowercase 64-hex SHA-256 commitment over non-empty bytes."""
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        raise ValueError("sha256 commitment requires non-empty bytes")
    return hashlib.sha256(bytes(data)).hexdigest()


def compute_inference_commitments(request_body: bytes, response_body: bytes) -> InferenceCommitments:
    """Compute deterministic BLAKE2b-256 SwarmDAG Merkle roots and SHA-256 digests for
    an inference request/response pair without retaining or logging any plaintext content."""
    in_root = compute_swarm_merkle_root_blake2b(request_body)
    out_root = compute_swarm_merkle_root_blake2b(response_body)
    return InferenceCommitments(
        input_root_hex=in_root.hex(),
        output_root_hex=out_root.hex(),
        input_sha256_hex=compute_sha256_commitment(request_body),
        output_sha256_hex=compute_sha256_commitment(response_body),
        input_bytes=len(request_body),
        output_bytes=len(response_body),
    )


def _len_prefixed_utf8(s: str) -> bytes:
    raw = s.encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def normalize_puc_nonce_hex(raw_nonce: str) -> str:
    trimmed = raw_nonce.strip() if isinstance(raw_nonce, str) else ""
    if (
        len(trimmed) < PUC_MIN_NONCE_BYTES * 2
        or len(trimmed) > PUC_MAX_NONCE_BYTES * 2
        or len(trimmed) % 2 != 0
        or not _HEX_RE.match(trimmed)
    ):
        raise ValueError(
            f"nonceHex must be {PUC_MIN_NONCE_BYTES}..{PUC_MAX_NONCE_BYTES} hex-encoded bytes"
        )
    return trimmed.lower()


def compute_puc_receipt_digest(
    *,
    job_id: str,
    worker_id: str,
    job_class: int,
    input_merkle_root_hex: str,
    output_merkle_root_hex: str,
    compute_units: int,
    completed_at_unix: int,
    deadline_unix: int,
    nonce_hex: str,
) -> bytes:
    """Compute the exact domain-separated BLAKE2b-256 PUC receipt digest matching both
    Go `qveil.PUCReceiptDigest` and Node `server.js:computePucReceiptDigest` bit-for-bit."""
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("job_id must be a non-empty string")
    if not isinstance(worker_id, str) or not _HEX64_RE.match(worker_id.strip()):
        raise ValueError("worker_id must be a 64-hex PQ identity pin")
    if not isinstance(job_class, int) or job_class < 0 or job_class > 3:
        raise ValueError("job_class must be an integer in 0..3")
    if not isinstance(compute_units, int) or compute_units < 1:
        raise ValueError("compute_units must be an integer >= 1")
    if completed_at_unix < 0 or deadline_unix < 0 or completed_at_unix > deadline_unix:
        raise ValueError("timestamps must be non-negative with completed_at_unix <= deadline_unix")

    norm_worker = worker_id.strip().lower()
    norm_nonce = normalize_puc_nonce_hex(nonce_hex)

    if not _HEX64_RE.match(input_merkle_root_hex) or not _HEX64_RE.match(output_merkle_root_hex):
        raise ValueError("input/output Merkle roots must be 64-hex digests")
    in_root = bytes.fromhex(input_merkle_root_hex)
    out_root = bytes.fromhex(output_merkle_root_hex)
    if in_root == b"\x00" * 32 or out_root == b"\x00" * 32:
        raise ValueError("input/output Merkle roots must be non-zero")

    transcript = b"".join([
        b"qveil-puc-receipt-v1:",
        _len_prefixed_utf8(job_id),
        _len_prefixed_utf8(norm_worker),
        bytes([job_class & 0xFF]),
        in_root,
        out_root,
        struct.pack(">QQQ", compute_units, completed_at_unix, deadline_unix),
        _len_prefixed_utf8(norm_nonce),
    ])
    return _blake2b_256(transcript)


def _normalize_openai_path(raw_path: str) -> str:
    if not isinstance(raw_path, str):
        return ""
    path_only = raw_path.split("?", 1)[0]
    if ".." in path_only or "\x00" in path_only or "\\" in path_only or "@" in path_only:
        return ""
    normalized = "/" + path_only.lstrip("/")
    if normalized.endswith("/") and len(normalized) > 1:
        normalized = normalized.rstrip("/")
    return normalized


def validate_openai_inference_request(
    path: str,
    body: bytes,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> Tuple[Dict[str, Any], str]:
    """Validate OpenAI-compatible `/v1/chat/completions` or `/v1/completions` request payload."""
    clean_path = _normalize_openai_path(path)
    if clean_path not in OPENAI_INFERENCE_PATHS:
        raise ValueError("unsupported inference endpoint path")
    if not isinstance(body, (bytes, bytearray)) or len(body) == 0:
        raise ValueError("request body is required")
    if len(body) > max_body_bytes:
        raise ValueError(f"request body exceeds {max_body_bytes} byte limit")
    try:
        payload = json.loads(bytes(body).decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"malformed JSON request body: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("request body must be a JSON object")

    model = payload.get("model")
    if not isinstance(model, str) or not model.strip():
        raise ValueError("OpenAI request requires non-empty string field 'model'")

    if clean_path == "/v1/chat/completions":
        messages = payload.get("messages")
        if not isinstance(messages, list) or len(messages) == 0:
            raise ValueError("/v1/chat/completions requires non-empty 'messages' list")
        for msg in messages:
            if not isinstance(msg, dict) or not isinstance(msg.get("role"), str) or "content" not in msg:
                raise ValueError("each message must be an object with string 'role' and 'content'")
    elif clean_path == "/v1/completions":
        prompt = payload.get("prompt")
        if not isinstance(prompt, (str, list)) or (isinstance(prompt, str) and not prompt) or (isinstance(prompt, list) and len(prompt) == 0):
            raise ValueError("/v1/completions requires non-empty 'prompt' string or list")

    return payload, clean_path


def _extract_compute_units_from_response(response_body: bytes) -> int:
    try:
        parsed = json.loads(response_body.decode("utf-8"))
        if isinstance(parsed, dict):
            usage = parsed.get("usage")
            if isinstance(usage, dict):
                total = usage.get("total_tokens")
                if isinstance(total, int) and total >= 1:
                    return total
                pt = usage.get("prompt_tokens")
                ct = usage.get("completion_tokens")
                if isinstance(pt, int) and isinstance(ct, int) and (pt + ct) >= 1:
                    return pt + ct
    except Exception:
        pass
    return max(1, (len(response_body) + 3) // 4)


def build_puc_inference_receipt(
    *,
    job_id: str,
    worker_id: str,
    request_body: bytes,
    response_body: bytes,
    compute_units: Optional[int] = None,
    completed_at_unix: Optional[int] = None,
    deadline_ttl_sec: int = 600,
    nonce_hex: Optional[str] = None,
    receipt_signer: Optional[Callable[[Dict[str, Any], bytes], Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], InferenceCommitments]:
    """Build a deterministic, zero-PII PUC inference attestation receipt (`jobClass = 2`)."""
    commitments = compute_inference_commitments(request_body, response_body)
    units = compute_units if (isinstance(compute_units, int) and compute_units >= 1) else _extract_compute_units_from_response(response_body)
    now_unix = int(time.time()) if completed_at_unix is None else int(completed_at_unix)
    deadline_unix = now_unix + max(1, int(deadline_ttl_sec))
    norm_nonce = normalize_puc_nonce_hex(nonce_hex) if nonce_hex is not None else secrets.token_hex(16)
    norm_worker = worker_id.strip().lower()

    digest = compute_puc_receipt_digest(
        job_id=job_id,
        worker_id=norm_worker,
        job_class=PUC_JOB_CLASS_INFERENCE_VERIFY,
        input_merkle_root_hex=commitments.input_root_hex,
        output_merkle_root_hex=commitments.output_root_hex,
        compute_units=units,
        completed_at_unix=now_unix,
        deadline_unix=deadline_unix,
        nonce_hex=norm_nonce,
    )

    receipt: Dict[str, Any] = {
        "jobId": job_id,
        "workerId": norm_worker,
        "jobClass": PUC_JOB_CLASS_INFERENCE_VERIFY,
        "jobClassName": "inference_verify",
        "inputMerkleRoot": commitments.input_root_hex,
        "outputMerkleRoot": commitments.output_root_hex,
        "inputSha256": commitments.input_sha256_hex,
        "outputSha256": commitments.output_sha256_hex,
        "computeUnits": units,
        "completedAtUnix": now_unix,
        "deadlineUnix": deadline_unix,
        "nonceHex": norm_nonce,
        "digestHex": digest.hex(),
    }

    if receipt_signer is not None:
        signed_fields = receipt_signer(dict(receipt), digest)
        if not isinstance(signed_fields, dict):
            raise ValueError("receipt_signer must return a dict of PQ signature fields")
        for key in ("workerPub", "workerSig", "attestations", "unitRate", "maxReward", "minQuorum"):
            if key in signed_fields:
                receipt[key] = signed_fields[key]

    return receipt, commitments


def _get_header_ci(headers: Mapping[str, str], target: str) -> str:
    lower_target = target.lower()
    for k, v in headers.items():
        if k.lower() == lower_target:
            return v
    return ""


def verify_puc_receipt_headers(
    request_body: bytes,
    response_body: bytes,
    response_headers: Mapping[str, str],
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Cryptographically verify that emitted `X-QVeil-Input-Root`, `X-QVeil-Output-Root`,
    `X-QVeil-Input-SHA256`, `X-QVeil-Output-SHA256`, and `X-QVeil-PUC-Receipt` headers
    bind bit-for-bit to request_body and response_body without tampering."""
    hdr_in_root = _get_header_ci(response_headers, "X-QVeil-Input-Root").strip().lower()
    hdr_out_root = _get_header_ci(response_headers, "X-QVeil-Output-Root").strip().lower()
    hdr_receipt_b64 = _get_header_ci(response_headers, "X-QVeil-PUC-Receipt").strip()

    if not hdr_in_root or not hdr_out_root or not hdr_receipt_b64:
        return False, "missing required Q-Veil PUC attestation headers", None

    try:
        expected = compute_inference_commitments(request_body, response_body)
    except Exception as exc:
        return False, f"invalid payload for commitment verification: {exc}", None

    if not hmac.compare_digest(hdr_in_root, expected.input_root_hex):
        return False, "X-QVeil-Input-Root does not match request BLAKE2b Merkle root", None
    if not hmac.compare_digest(hdr_out_root, expected.output_root_hex):
        return False, "X-QVeil-Output-Root does not match response BLAKE2b Merkle root", None

    hdr_in_sha = _get_header_ci(response_headers, "X-QVeil-Input-SHA256").strip().lower()
    if hdr_in_sha and not hmac.compare_digest(hdr_in_sha, expected.input_sha256_hex):
        return False, "X-QVeil-Input-SHA256 mismatch", None
    hdr_out_sha = _get_header_ci(response_headers, "X-QVeil-Output-SHA256").strip().lower()
    if hdr_out_sha and not hmac.compare_digest(hdr_out_sha, expected.output_sha256_hex):
        return False, "X-QVeil-Output-SHA256 mismatch", None

    try:
        raw_receipt = base64.b64decode(hdr_receipt_b64, validate=True)
        receipt = json.loads(raw_receipt.decode("utf-8"))
        if not isinstance(receipt, dict):
            return False, "X-QVeil-PUC-Receipt must decode to JSON object", None
    except Exception as exc:
        return False, f"invalid X-QVeil-PUC-Receipt encoding: {exc}", None

    if receipt.get("jobClass") != PUC_JOB_CLASS_INFERENCE_VERIFY:
        return False, "PUC receipt jobClass must be inference_verify (2)", None

    rec_in_root = str(receipt.get("inputMerkleRoot", "")).strip().lower()
    rec_out_root = str(receipt.get("outputMerkleRoot", "")).strip().lower()
    if not hmac.compare_digest(rec_in_root, expected.input_root_hex):
        return False, "PUC receipt inputMerkleRoot mismatch", None
    if not hmac.compare_digest(rec_out_root, expected.output_root_hex):
        return False, "PUC receipt outputMerkleRoot mismatch", None

    if "inputSha256" in receipt and not hmac.compare_digest(str(receipt["inputSha256"]).lower(), expected.input_sha256_hex):
        return False, "PUC receipt inputSha256 mismatch", None
    if "outputSha256" in receipt and not hmac.compare_digest(str(receipt["outputSha256"]).lower(), expected.output_sha256_hex):
        return False, "PUC receipt outputSha256 mismatch", None

    try:
        expected_digest = compute_puc_receipt_digest(
            job_id=str(receipt.get("jobId", "")),
            worker_id=str(receipt.get("workerId", "")),
            job_class=int(receipt.get("jobClass", -1)),
            input_merkle_root_hex=rec_in_root,
            output_merkle_root_hex=rec_out_root,
            compute_units=int(receipt.get("computeUnits", 0)),
            completed_at_unix=int(receipt.get("completedAtUnix", -1)),
            deadline_unix=int(receipt.get("deadlineUnix", -1)),
            nonce_hex=str(receipt.get("nonceHex", "")),
        ).hex()
    except Exception as exc:
        return False, f"malformed PUC receipt fields: {exc}", None

    claimed_digest = str(receipt.get("digestHex", "")).strip().lower()
    if not _HEX64_RE.match(claimed_digest) or not hmac.compare_digest(claimed_digest, expected_digest):
        return False, "PUC receipt BLAKE2b-256 digest mismatch (tampered receipt)", None

    return True, "ok", receipt


UpstreamHandler = Callable[[str, Dict[str, str], bytes], Tuple[int, Dict[str, str], bytes]]


class QVeilPrivateInferenceMiddleware:
    """Zero-knowledge private AI inference middleware supporting OpenAI `/v1/chat/completions`
    and `/v1/completions`, blind voucher & PQ session enforcement, identifying-header stripping,
    and deterministic BLAKE2b/SHA-256 PUC attestation header emission with ZERO prompt logging."""

    def __init__(
        self,
        *,
        issuer_url: str = "",
        worker_id: Optional[str] = None,
        privacy_mode: bool = True,
        require_voucher: bool = True,
        require_pq_session: bool = False,
        voucher_verifier: Optional[Callable[[str], VoucherVerifyResult]] = None,
        receipt_signer: Optional[Callable[[Dict[str, Any], bytes], Dict[str, Any]]] = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        if worker_id is None:
            worker_id = hashlib.sha3_256(b"qveil-python-worker:" + os.urandom(32)).hexdigest()
        if not _HEX64_RE.match(worker_id):
            raise ValueError("worker_id must be a 64-hex PQ identity pin")
        if require_voucher and not issuer_url and voucher_verifier is None:
            raise ValueError("require_voucher=True requires issuer_url or voucher_verifier")

        self.issuer_url = issuer_url
        self.worker_id = worker_id.lower()
        self.privacy_mode = bool(privacy_mode)
        self.require_voucher = bool(require_voucher)
        self.require_pq_session = bool(require_pq_session)
        self._voucher_verifier = voucher_verifier
        self._receipt_signer = receipt_signer
        self.max_body_bytes = int(max_body_bytes)

        self._lock = threading.Lock()
        self._requests_served = 0
        self._requests_rejected = 0
        self._tokens_metered = 0

    @property
    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "requests_served": self._requests_served,
                "requests_rejected": self._requests_rejected,
                "tokens_metered": self._tokens_metered,
            }

    def _record_rejection(self) -> None:
        with self._lock:
            self._requests_rejected += 1

    def _record_success(self, compute_units: int) -> None:
        with self._lock:
            self._requests_served += 1
            self._tokens_metered += compute_units

    def _verify_voucher(self, voucher_b64: str) -> VoucherVerifyResult:
        if self._voucher_verifier is not None:
            return self._voucher_verifier(voucher_b64)
        return verify_qveil_voucher(self.issuer_url, voucher_b64)

    def process_request(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        upstream_handler: UpstreamHandler,
    ) -> Tuple[int, Dict[str, str], bytes]:
        if method.upper() != "POST":
            self._record_rejection()
            return 405, {"Content-Type": "application/json"}, json.dumps({"error": "method not allowed"}).encode("utf-8")

        # 1. Validate path & OpenAI request structure BEFORE redeeming paid blind vouchers!
        try:
            _, clean_path = validate_openai_inference_request(path, body, max_body_bytes=self.max_body_bytes)
        except ValueError as exc:
            self._record_rejection()
            status = 413 if "exceeds" in str(exc) else 400
            return status, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")

        # 2. Validate optional/required Q-Veil PQ session pin header fail-closed.
        raw_pq_session = _get_header_ci(headers, "X-QVeil-PQ-Session")
        pq_session_id: Optional[str] = None
        if raw_pq_session:
            pq_session_id = validate_pq_session_header(raw_pq_session)
            if pq_session_id is None:
                self._record_rejection()
                return 403, {"Content-Type": "application/json"}, json.dumps({"error": "invalid X-QVeil-PQ-Session pin"}).encode("utf-8")
        elif self.require_pq_session:
            self._record_rejection()
            return 401, {"Content-Type": "application/json"}, json.dumps({"error": "missing required X-QVeil-PQ-Session header"}).encode("utf-8")

        # 3. Enforce RFC 9474 zero-knowledge blind voucher redemption.
        if self.require_voucher:
            voucher_hdr = _get_header_ci(headers, "X-QVeil-Voucher")
            if not voucher_hdr:
                self._record_rejection()
                return 401, {"Content-Type": "application/json"}, json.dumps({"error": "missing X-QVeil-Voucher header"}).encode("utf-8")
            vr = self._verify_voucher(voucher_hdr)
            if not vr.valid:
                self._record_rejection()
                return 403, {"Content-Type": "application/json"}, json.dumps({"error": vr.error or "voucher rejected"}).encode("utf-8")

        # 4. Strip client-identifying headers BEFORE invoking upstream OpenAI backend.
        sanitized_headers = sanitize_headers_for_zk_inference(headers, privacy_mode=self.privacy_mode)
        if pq_session_id is not None:
            sanitized_headers["X-QVeil-PQ-Session"] = pq_session_id

        # 5. Execute upstream inference handler (ZERO raw prompt/response logging!).
        up_status, up_headers, up_body = upstream_handler(clean_path, sanitized_headers, body)
        resp_headers = dict(up_headers)

        if 200 <= up_status < 300 and up_body:
            job_id = f"qveil-inf-{secrets.token_hex(8)}"
            receipt, commitments = build_puc_inference_receipt(
                job_id=job_id,
                worker_id=self.worker_id,
                request_body=body,
                response_body=up_body,
                receipt_signer=self._receipt_signer,
            )
            receipt_json = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
            resp_headers["X-QVeil-Input-Root"] = commitments.input_root_hex
            resp_headers["X-QVeil-Output-Root"] = commitments.output_root_hex
            resp_headers["X-QVeil-Input-SHA256"] = commitments.input_sha256_hex
            resp_headers["X-QVeil-Output-SHA256"] = commitments.output_sha256_hex
            resp_headers["X-QVeil-PUC-Receipt"] = base64.b64encode(receipt_json).decode("ascii")
            resp_headers["X-QVeil-ZK-Verified"] = "true"
            resp_headers["X-QVeil-Privacy-Mode"] = "strict" if self.privacy_mode else "standard"
            self._record_success(int(receipt["computeUnits"]))
            # Safe zero-PII audit log: ONLY cryptographic commitments and byte/token counts.
            logger.info(
                "zk_inference_complete path=%s status=%d in_bytes=%d out_bytes=%d units=%d in_root=%s out_root=%s",
                clean_path,
                up_status,
                commitments.input_bytes,
                commitments.output_bytes,
                receipt["computeUnits"],
                commitments.input_root_hex[:16],
                commitments.output_root_hex[:16],
            )
        else:
            self._record_rejection()

        return up_status, resp_headers, up_body

    def create_http_server(
        self,
        bind_addr: Tuple[str, int],
        upstream_handler: UpstreamHandler,
    ) -> ThreadingHTTPServer:
        """Create a concurrent stdlib ThreadingHTTPServer wrapping upstream_handler with this middleware."""
        middleware = self

        class _ZKInferenceHTTPHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                # Suppress default BaseHTTPRequestHandler stdout logging (avoids logging client IPs).
                return

            def do_POST(self) -> None:
                try:
                    content_length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_response(400)
                    self.end_headers()
                    return
                if content_length < 0 or content_length > middleware.max_body_bytes + 1:
                    self.send_response(413)
                    self.end_headers()
                    return
                body = self.rfile.read(content_length) if content_length > 0 else b""
                hdrs = {k: v for k, v in self.headers.items()}
                status, out_headers, out_body = middleware.process_request(
                    "POST", self.path, hdrs, body, upstream_handler
                )
                self.send_response(status)
                for k, v in out_headers.items():
                    if k.lower() != "content-length":
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(out_body)))
                self.end_headers()
                self.wfile.write(out_body)

        class _QVeilThreadingHTTPServer(ThreadingHTTPServer):
            request_queue_size = 128
            daemon_threads = True
            allow_reuse_address = True

        return _QVeilThreadingHTTPServer(bind_addr, _ZKInferenceHTTPHandler)


class _IncrementalSwarmOutputHasher:
    """Constant-memory incremental SHA-256 + BLAKE2b-256 SwarmDAG Merkle hasher for streaming responses."""

    def __init__(self, chunk_size: int = SWARM_CHUNK_SIZE) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self._chunk_size = chunk_size
        self._sha256 = hashlib.sha256()
        self._blake2b_stream = hashlib.blake2b(digest_size=32)
        self._buf = bytearray()
        self._stack: list[Tuple[int, bytes]] = []
        self.total_bytes = 0

    def update(self, data: bytes) -> None:
        if not data:
            return
        self.total_bytes += len(data)
        self._sha256.update(data)
        self._blake2b_stream.update(data)
        self._buf.extend(data)
        while len(self._buf) >= self._chunk_size:
            block = bytes(self._buf[: self._chunk_size])
            del self._buf[: self._chunk_size]
            self._push_leaf(_blake2b_256(b"\x00" + block))

    def _push_leaf(self, leaf_hash: bytes) -> None:
        height = 0
        node = leaf_hash
        while self._stack and self._stack[-1][0] == height:
            _, left = self._stack.pop()
            node = _blake2b_256(b"\x01" + left + node)
            height += 1
        self._stack.append((height, node))

    def finalize(self) -> Tuple[str, str, str]:
        """Return (swarm_merkle_root_hex, sha256_hex, blake2b_hex) matching compute_swarm_merkle_root_blake2b."""
        if self.total_bytes == 0:
            raise ValueError("merkle commitment requires non-empty bytes")
        stack = list(self._stack)
        if self._buf:
            height = 0
            node = _blake2b_256(b"\x00" + bytes(self._buf))
            while stack and stack[-1][0] == height:
                _, left = stack.pop()
                node = _blake2b_256(b"\x01" + left + node)
                height += 1
            stack.append((height, node))
        while len(stack) > 1:
            right_h, right = stack.pop()
            left_h, left = stack[-1]
            while right_h < left_h:
                right = _blake2b_256(b"\x02" + right)
                right_h += 1
            stack.pop()
            merged = _blake2b_256(b"\x01" + left + right)
            merged_h = left_h + 1
            while stack and stack[-1][0] == merged_h:
                _, prev_left = stack.pop()
                merged = _blake2b_256(b"\x01" + prev_left + merged)
                merged_h += 1
            stack.append((merged_h, merged))
        return (
            stack[0][1].hex(),
            self._sha256.hexdigest(),
            self._blake2b_stream.hexdigest(),
        )


class QVeilASGIPrivateInferenceMiddleware:
    """ASGI 3.0 middleware adapter for FastAPI / Starlette OpenAI-compatible inference servers."""

    def __init__(
        self,
        app: Any,
        middleware: QVeilPrivateInferenceMiddleware,
        *,
        pad_sse: Optional[bool] = None,
        sse_pad_block_size: int = SSE_PAD_BLOCK_SIZE,
    ) -> None:
        self.app = app
        self.middleware = middleware
        self.pad_sse = middleware.privacy_mode if pad_sse is None else bool(pad_sse)
        self.sse_pad_block_size = int(sse_pad_block_size)

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or _normalize_openai_path(scope.get("path", "")) not in OPENAI_INFERENCE_PATHS:
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET"))
        if method.upper() != "POST":
            self.middleware._record_rejection()
            await send({
                "type": "http.response.start",
                "status": 405,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"allow", b"POST"),
                ],
            })
            await send({"type": "http.response.body", "body": b'{"error":"method not allowed"}'})
            return

        body_chunks = []
        total = 0
        more_body = True
        while more_body:
            event = await receive()
            chunk = event.get("body", b"")
            total += len(chunk)
            if total > self.middleware.max_body_bytes:
                self.middleware._record_rejection()
                await send({
                    "type": "http.response.start",
                    "status": 413,
                    "headers": [(b"content-type", b"application/json")],
                })
                await send({"type": "http.response.body", "body": b'{"error":"request body too large"}'})
                return
            body_chunks.append(chunk)
            more_body = bool(event.get("more_body", False))
        req_body = b"".join(body_chunks)

        req_headers = {
            k.decode("latin-1"): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        path = str(scope.get("path", ""))

        # Validate & authenticate before invoking downstream ASGI app.
        try:
            req_payload, clean_path = validate_openai_inference_request(
                path, req_body, max_body_bytes=self.middleware.max_body_bytes
            )
        except ValueError as exc:
            self.middleware._record_rejection()
            await send({
                "type": "http.response.start",
                "status": 400,
                "headers": [(b"content-type", b"application/json")],
            })
            await send({"type": "http.response.body", "body": json.dumps({"error": str(exc)}).encode("utf-8")})
            return

        raw_pq = _get_header_ci(req_headers, "X-QVeil-PQ-Session")
        pq_id = validate_pq_session_header(raw_pq) if raw_pq else None
        if raw_pq and pq_id is None:
            self.middleware._record_rejection()
            await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"error":"invalid X-QVeil-PQ-Session pin"}'})
            return
        if self.middleware.require_pq_session and pq_id is None:
            self.middleware._record_rejection()
            await send({"type": "http.response.start", "status": 401, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"error":"missing X-QVeil-PQ-Session"}'})
            return

        if self.middleware.require_voucher:
            vhdr = _get_header_ci(req_headers, "X-QVeil-Voucher")
            if not vhdr:
                vr = VoucherVerifyResult(valid=False, error="missing X-QVeil-Voucher header")
            else:
                vr = await asyncio.to_thread(self.middleware._verify_voucher, vhdr)
            if not vr.valid:
                self.middleware._record_rejection()
                code = 401 if not vhdr else 403
                await send({"type": "http.response.start", "status": code, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": json.dumps({"error": vr.error}).encode("utf-8")})
                return

        sanitized = sanitize_headers_for_zk_inference(req_headers, privacy_mode=self.middleware.privacy_mode)
        if pq_id is not None:
            sanitized["X-QVeil-PQ-Session"] = pq_id

        clean_scope = dict(scope)
        clean_scope["path"] = clean_path
        clean_scope["headers"] = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in sanitized.items()]
        if self.middleware.privacy_mode:
            clean_scope["client"] = ("127.0.0.1", 0)

        sent_body = False

        async def replay_receive() -> Dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": req_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        req_wants_stream = bool(req_payload.get("stream", False))
        resp_status = 500
        resp_headers_raw: list[Tuple[bytes, bytes]] = []
        resp_chunks: list[bytes] = []

        is_streaming = False
        apply_sse_padding = False
        stream_finished = False
        sse_line_buf = bytearray()
        stream_hasher = _IncrementalSwarmOutputHasher()
        req_in_root_hex = ""
        req_in_sha256_hex = ""

        def _transform_sse_bytes(raw_chunk: bytes, flush: bool) -> bytes:
            if not apply_sse_padding:
                return raw_chunk
            if raw_chunk:
                sse_line_buf.extend(raw_chunk)
            complete_lines: list[str] = []
            while True:
                nl_idx = sse_line_buf.find(b"\n")
                if nl_idx == -1:
                    break
                line_bytes = bytes(sse_line_buf[:nl_idx])
                del sse_line_buf[: nl_idx + 1]
                complete_lines.append(line_bytes.decode("utf-8", errors="replace").rstrip("\r"))
            if flush and sse_line_buf:
                tail_bytes = bytes(sse_line_buf)
                sse_line_buf.clear()
                complete_lines.append(tail_bytes.decode("utf-8", errors="replace").rstrip("\r"))
            if not complete_lines:
                return b""
            return b"".join(pad_sse_stream(complete_lines, block_size=self.sse_pad_block_size))

        def _finalize_stream_metrics() -> None:
            nonlocal stream_finished
            if stream_finished:
                return
            stream_finished = True
            if stream_hasher.total_bytes > 0:
                out_root_hex, out_sha256_hex, _ = stream_hasher.finalize()
                units = max(1, (stream_hasher.total_bytes + 3) // 4)
                self.middleware._record_success(units)
                logger.info(
                    "zk_inference_complete path=%s status=%d streaming=true in_bytes=%d out_bytes=%d units=%d in_root=%s out_root=%s out_sha256=%s",
                    clean_path,
                    resp_status,
                    len(req_body),
                    stream_hasher.total_bytes,
                    units,
                    req_in_root_hex[:16],
                    out_root_hex[:16],
                    out_sha256_hex[:16],
                )
            else:
                self.middleware._record_rejection()

        async def capture_send(event: Dict[str, Any]) -> None:
            nonlocal resp_status, resp_headers_raw, is_streaming, apply_sse_padding
            nonlocal req_in_root_hex, req_in_sha256_hex
            if event["type"] == "http.response.start":
                resp_status = int(event["status"])
                resp_headers_raw = list(event.get("headers", []))
                resp_ct = ""
                for k, v in resp_headers_raw:
                    if k.lower() == b"content-type":
                        resp_ct = v.decode("latin-1").lower()
                        break
                is_sse_ct = "text/event-stream" in resp_ct
                if 200 <= resp_status < 300 and (is_sse_ct or req_wants_stream):
                    is_streaming = True
                    apply_sse_padding = self.pad_sse and (is_sse_ct or "application/json" not in resp_ct)
                    req_in_root_hex = compute_swarm_merkle_root_blake2b(req_body).hex()
                    req_in_sha256_hex = compute_sha256_commitment(req_body)
                    stream_headers = [
                        (k, v)
                        for k, v in resp_headers_raw
                        if k.lower() not in (
                            b"content-length",
                            b"x-qveil-input-root",
                            b"x-qveil-input-sha256",
                            b"x-qveil-zk-verified",
                            b"x-qveil-privacy-mode",
                            b"x-qveil-streaming",
                        )
                    ]
                    stream_headers.extend([
                        (b"x-qveil-input-root", req_in_root_hex.encode("ascii")),
                        (b"x-qveil-input-sha256", req_in_sha256_hex.encode("ascii")),
                        (b"x-qveil-zk-verified", b"true"),
                        (b"x-qveil-privacy-mode", b"strict" if self.middleware.privacy_mode else b"standard"),
                        (b"x-qveil-streaming", b"true"),
                    ])
                    await send({
                        "type": "http.response.start",
                        "status": resp_status,
                        "headers": stream_headers,
                    })
            elif event["type"] == "http.response.body":
                body_part = event.get("body", b"")
                more = bool(event.get("more_body", False))
                if is_streaming:
                    out_part = _transform_sse_bytes(body_part, flush=not more)
                    if out_part:
                        stream_hasher.update(out_part)
                    if out_part or not more:
                        await send({
                            "type": "http.response.body",
                            "body": out_part,
                            "more_body": more,
                        })
                    if not more:
                        _finalize_stream_metrics()
                else:
                    resp_chunks.append(body_part)

        await self.app(clean_scope, replay_receive, capture_send)

        if is_streaming:
            if not stream_finished:
                tail_part = _transform_sse_bytes(b"", flush=True)
                if tail_part:
                    stream_hasher.update(tail_part)
                await send({
                    "type": "http.response.body",
                    "body": tail_part,
                    "more_body": False,
                })
                _finalize_stream_metrics()
            return

        resp_body = b"".join(resp_chunks)

        out_headers = [(k, v) for k, v in resp_headers_raw if k.lower() != b"content-length"]
        if 200 <= resp_status < 300 and resp_body:
            receipt, commitments = build_puc_inference_receipt(
                job_id=f"qveil-inf-{secrets.token_hex(8)}",
                worker_id=self.middleware.worker_id,
                request_body=req_body,
                response_body=resp_body,
                receipt_signer=self.middleware._receipt_signer,
            )
            receipt_b64 = base64.b64encode(
                json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
            out_headers.extend([
                (b"x-qveil-input-root", commitments.input_root_hex.encode("ascii")),
                (b"x-qveil-output-root", commitments.output_root_hex.encode("ascii")),
                (b"x-qveil-input-sha256", commitments.input_sha256_hex.encode("ascii")),
                (b"x-qveil-output-sha256", commitments.output_sha256_hex.encode("ascii")),
                (b"x-qveil-puc-receipt", receipt_b64.encode("ascii")),
                (b"x-qveil-zk-verified", b"true"),
            ])
            self.middleware._record_success(int(receipt["computeUnits"]))
        else:
            self.middleware._record_rejection()
        out_headers.append((b"content-length", str(len(resp_body)).encode("ascii")))
        await send({"type": "http.response.start", "status": resp_status, "headers": out_headers})
        await send({"type": "http.response.body", "body": resp_body})
