"""
qveil_ai — 1-Line Zero-Knowledge Private AI SDK for api.tsotchke.ai/v1 (Mothra)

Drop-in client that automatically rotates single-use RFC 9474 unlinkable blind vouchers
from `qveil-vouchers.json`, attaches `X-QVeil-Voucher` (base64), and transparently
strips uniform 256-byte SSE padding (`X-QVeil-SSE-Padded: 256`).

Zero external dependencies (uses Python stdlib urllib only).
"""

from __future__ import annotations

import base64
import json
import os
import urllib.request
from pathlib import Path
from typing import Dict, Iterator, List, Optional


class QVeilVoucherWallet:
    """Manages local unspent RFC 9474 blind vouchers and persists remaining vouchers atomically."""

    def __init__(self, voucher_file: str):
        self.path = Path(voucher_file)
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self.vouchers: List[dict] = raw if isinstance(raw, list) else [raw]

    def remaining(self) -> int:
        return len(self.vouchers)

    def pop_header_value(self) -> str:
        if not self.vouchers:
            raise RuntimeError(
                f"No unspent Q-Veil blind vouchers left in {self.path}. "
                "Mint fresh unlinkable vouchers at https://issuer.tsotchke.net"
            )
        voucher = self.vouchers.pop(0)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.vouchers, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)
        return base64.b64encode(json.dumps(voucher).encode("utf-8")).decode("ascii")


def parse_padded_sse_line(raw_line: str) -> Optional[dict]:
    """Parses a standard or 256-byte uniformly padded SSE data line from Mothra ZK mode."""
    line = raw_line.strip()
    if not line or line.startswith(":"):
        return None
    if not line.startswith("data:"):
        return None
    payload = line[5:].strip()
    if payload == "[DONE]":
        return {"done": True}
    return json.loads(payload)


class QVeilAI:
    """1-line Zero-Knowledge Private AI client for api.tsotchke.ai/v1."""

    def __init__(
        self,
        voucher_file: str,
        base_url: str = "https://api.tsotchke.ai/v1",
        timeout: int = 60,
    ):
        self.base_url = base_url.rstrip("/")
        self.wallet = QVeilVoucherWallet(voucher_file)
        self.timeout = timeout

    def chat_complete(
        self,
        messages: List[Dict[str, str]],
        model: str = "selenite-qwen4-35b-a3b-abliterated-facet",
        max_tokens: int = 512,
        temperature: float = 0.7,
    ) -> dict:
        voucher_b64 = self.wallet.pop_header_value()
        body = json.dumps({
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": False,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-QVeil-Voucher": voucher_b64,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def chat_stream(
        self,
        messages: List[Dict[str, str]],
        model: str = "selenite-qwen4-35b-a3b-abliterated-facet",
        max_tokens: int = 512,
        temperature: float = 0.7,
    ) -> Iterator[dict]:
        voucher_b64 = self.wallet.pop_header_value()
        body = json.dumps({
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": True,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
                "X-QVeil-Voucher": voucher_b64,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            for raw in resp:
                parsed = parse_padded_sse_line(raw.decode("utf-8", errors="replace"))
                if parsed is not None:
                    if parsed.get("done"):
                        break
                    yield parsed
