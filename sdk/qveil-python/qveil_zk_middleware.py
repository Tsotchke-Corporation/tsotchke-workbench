"""
Q-Veil Zero-Knowledge Inference Middleware for Mothra (api.tsotchke.ai/v1) & FastAPI.

Supports dual-mode admission on Day 1:
  1. Standard Bearer API keys (OpenRouter / Venice / enterprise marketplaces)
  2. Zero-Knowledge RFC 9474 Blind Vouchers via `X-QVeil-Voucher` header:
     - Calls qveil-issuer `POST /v1/vouchers/verify` (RAM-only nullifier redemption)
     - Strips all client-identifying headers (IP, Cookie, User-Agent, Origin, Referer)
     - Pads SSE streaming token chunks to uniform 256-byte boundaries using valid
       RFC 8895 SSE comment padding (defeats encrypted token-length side-channel attacks).
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, Optional

SSE_PAD_BLOCK_SIZE = 256

STRIPPED_HEADERS = frozenset({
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
    "authorization",
    "proxy-authorization",
    "cookie",
    "user-agent",
    "origin",
    "referer",
    "x-qveil-voucher",
    "x-qveil-zk-verified",
})


@dataclass(frozen=True)
class VoucherVerifyResult:
    valid: bool
    epoch: str = ""
    nullifier_hash: str = ""
    error: str = ""


def verify_qveil_voucher(issuer_url: str, voucher_header_b64: str, timeout: float = 5.0) -> VoucherVerifyResult:
    """Verify & redeem a base64-encoded RFC 9474 AccessVoucher against qveil-issuer."""
    if not voucher_header_b64 or not voucher_header_b64.strip():
        return VoucherVerifyResult(valid=False, error="missing X-QVeil-Voucher header")
    try:
        raw_json = base64.b64decode(voucher_header_b64.strip(), validate=True)
        json.loads(raw_json.decode("utf-8"))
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
            body = json.loads(resp.read().decode("utf-8"))
            if resp.status == 200 and body.get("valid") is True:
                return VoucherVerifyResult(
                    valid=True,
                    epoch=str(body.get("epoch", "")),
                    nullifier_hash=str(body.get("nullifierHash", "")),
                )
            return VoucherVerifyResult(valid=False, error="voucher rejected")
    except urllib.error.HTTPError as exc:
        msg = exc.read().decode("utf-8", errors="replace").strip()
        return VoucherVerifyResult(valid=False, error=msg or f"HTTP {exc.code}")
    except Exception as exc:
        return VoucherVerifyResult(valid=False, error=f"issuer unreachable: {exc}")


def sanitize_headers_for_zk_inference(headers: Dict[str, str]) -> Dict[str, str]:
    """Strip all client-identifying HTTP headers before forwarding prompts to Mothra."""
    out: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() not in STRIPPED_HEADERS:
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
    """Wrap a Mothra OpenAI SSE generator so every emitted token chunk has uniform padded size."""
    for line in lines:
        if line.startswith("data:"):
            yield pad_sse_chunk(line, block_size=block_size)
