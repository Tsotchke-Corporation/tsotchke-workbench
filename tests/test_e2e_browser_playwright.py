#!/usr/bin/env python3
"""Real Headless Chromium & WebKit Playwright E2E Suite for Tsotchke Workbench.

Spawns an ephemeral local `node server.js` bound to a free localhost port with an
isolated temp PUC nonce WAL path, then runs real headless Chromium AND headless
WebKit (Safari engine) against `/whisper` and `/drop`:
  1. Zero CSP violations, console errors, or uncaught page errors on `/drop` and `/whisper`.
  2. Real 2-party Post-Quantum Room E2E across 2 isolated browser contexts:
     - Optional 6-digit PIN creation & `#r=...&ik=...&pin=1` invite link
     - Bot Shield verification (no handshake POSTs before user clicks Join)
     - Full real Moonlab WASM X25519 + ML-KEM-1024 + HQC-256 + ML-DSA-87 + Ed25519 handshake
     - Matching 16-hex SAS verification code on both Context A and Context B
     - Bidirectional E2E encrypted chat verification
     - Real multi-chunk (1.5 MiB+) random binary file drop with exact byte-length & SHA-256 verification
  3. 3rd-party room intrusion test: Context C is rejected with HTTP 403 and stays locked out.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
FILE_DROP_BYTES = (3 * 512 * 1024) + 137  # 1,573,001 bytes (~1.5 MiB -> 4 chunks)

CSP_CAPTURE_INIT_SCRIPT = """
(() => {
  window.__cspViolations = [];
  window.addEventListener('securitypolicyviolation', (ev) => {
    window.__cspViolations.push({
      violatedDirective: ev.violatedDirective || '',
      effectiveDirective: ev.effectiveDirective || '',
      blockedURI: ev.blockedURI || '',
      sourceFile: ev.sourceFile || '',
      lineNumber: ev.lineNumber || 0,
    });
  });
})();
"""


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return int(sock.getsockname()[1])


def _wait_for_http_ready(url: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"Server did not become ready at {url} within {timeout_s}s: {last_err}")


def _attach_error_collectors(page) -> tuple[list[str], list[str]]:
    console_errors: list[str] = []
    page_errors: list[str] = []

    def on_console(msg) -> None:
        if msg.type == "error":
            console_errors.append(msg.text)

    def on_pageerror(err) -> None:
        page_errors.append(str(err))

    page.on("console", on_console)
    page.on("pageerror", on_pageerror)
    return console_errors, page_errors


class TestWorkbenchPlaywrightE2E(unittest.TestCase):
    server_proc: subprocess.Popen | None = None
    temp_dir: tempfile.TemporaryDirectory | None = None
    base_url: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory(prefix="qveil-playwright-e2e-")
        port = _pick_free_port()
        wal_path = os.path.join(cls.temp_dir.name, "puc-nonces.wal.jsonl")
        env = os.environ.copy()
        env["PORT"] = str(port)
        env["QVEIL_PUC_NONCE_WAL"] = wal_path

        cls.server_proc = subprocess.Popen(
            ["node", str(REPO_ROOT / "server.js")],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        cls.base_url = f"http://127.0.0.1:{port}"
        try:
            _wait_for_http_ready(f"{cls.base_url}/drop", timeout_s=20.0)
        except Exception:
            cls._stop_server()
            raise

    @classmethod
    def _stop_server(cls) -> None:
        if cls.server_proc is not None:
            if cls.server_proc.poll() is None:
                cls.server_proc.terminate()
                try:
                    cls.server_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    cls.server_proc.kill()
                    cls.server_proc.wait(timeout=5)
            for stream in (cls.server_proc.stdout, cls.server_proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            cls.server_proc = None
        if cls.temp_dir is not None:
            cls.temp_dir.cleanup()
            cls.temp_dir = None

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stop_server()

    def _run_full_e2e_for_engine(self, engine_name: str) -> None:
        assert self.temp_dir is not None
        with sync_playwright() as pw:
            browser_type = getattr(pw, engine_name)
            browser = browser_type.launch(headless=True)
            ctx_whisper = None
            ctx_a = None
            ctx_b = None
            ctx_c = None
            try:
                # ----------------------------------------------------------
                # 1. Zero CSP / Console / Page Errors on /whisper
                # ----------------------------------------------------------
                ctx_whisper = browser.new_context()
                ctx_whisper.add_init_script(CSP_CAPTURE_INIT_SCRIPT)
                page_w = ctx_whisper.new_page()
                w_console_errs, w_page_errs = _attach_error_collectors(page_w)

                resp_w = page_w.goto(f"{self.base_url}/whisper", wait_until="networkidle")
                self.assertIsNotNone(resp_w)
                self.assertEqual(resp_w.status, 200)
                page_w.wait_for_function(
                    """() => {
                        const el = document.getElementById('invite-link');
                        return el && el.value && el.value.includes('/whisper#peer=');
                    }""",
                    timeout=15_000,
                )
                whisper_invite = page_w.locator("#invite-link").input_value()
                self.assertIn("/whisper#peer=", whisper_invite)
                whisper_meta = page_w.locator("#my-meta").text_content() or ""
                self.assertIn("Mailbox Tag", whisper_meta)

                w_csp = page_w.evaluate("() => window.__cspViolations")
                self.assertEqual(w_csp, [], f"[{engine_name}] /whisper CSP violations: {w_csp}")
                self.assertEqual(w_console_errs, [], f"[{engine_name}] /whisper console errors: {w_console_errs}")
                self.assertEqual(w_page_errs, [], f"[{engine_name}] /whisper page errors: {w_page_errs}")

                # ----------------------------------------------------------
                # 2. Real 2-Party Post-Quantum Room E2E on /drop
                # ----------------------------------------------------------
                ctx_a = browser.new_context(accept_downloads=True)
                ctx_a.add_init_script(CSP_CAPTURE_INIT_SCRIPT)
                page_a = ctx_a.new_page()
                a_console_errs, a_page_errs = _attach_error_collectors(page_a)

                resp_a = page_a.goto(f"{self.base_url}/drop", wait_until="networkidle")
                self.assertIsNotNone(resp_a)
                self.assertEqual(resp_a.status, 200)
                page_a.wait_for_selector("#crypto-pill.ok", timeout=20_000)

                # Generate 6-digit PIN and create Quantum-Safe Room
                page_a.click("#gen-pin-btn")
                pin = page_a.locator("#create-pin-input").input_value().strip()
                self.assertRegex(pin, r"^\d{6}$", f"[{engine_name}] invalid generated PIN: {pin!r}")

                page_a.click("#create-room-btn")
                page_a.wait_for_function(
                    """() => {
                        const el = document.getElementById('invite-link');
                        const txt = el ? el.textContent.trim() : '';
                        return txt.includes('/drop#r=qv-') && txt.includes('&ik=') && txt.includes('&pin=1');
                    }""",
                    timeout=20_000,
                )
                invite_link = (page_a.locator("#invite-link").text_content() or "").strip()
                self.assertRegex(
                    invite_link,
                    r"^http://127\.0\.0\.1:\d+/drop#r=qv-[0-9a-f]+&ik=[0-9a-f]+&pin=1$",
                    f"[{engine_name}] unexpected invite link: {invite_link}",
                )
                room_id_match = re.search(r"#r=(qv-[0-9a-f]+)&", invite_link)
                self.assertIsNotNone(room_id_match)
                room_id = room_id_match.group(1)

                # Context B opens invite link -> verify Bot Shield blocks auto-handshake
                ctx_b = browser.new_context(accept_downloads=True)
                ctx_b.add_init_script(CSP_CAPTURE_INIT_SCRIPT)
                page_b = ctx_b.new_page()
                b_console_errs, b_page_errs = _attach_error_collectors(page_b)

                b_qveil_posts_before_join: list[str] = []
                b_joined = False

                def on_b_request(req) -> None:
                    if not b_joined and req.method == "POST" and "/api/qveil/" in req.url:
                        b_qveil_posts_before_join.append(req.url)

                page_b.on("request", on_b_request)
                resp_b = page_b.goto(invite_link, wait_until="networkidle")
                self.assertIsNotNone(resp_b)
                self.assertEqual(resp_b.status, 200)
                page_b.wait_for_selector("#crypto-pill.ok", timeout=20_000)
                page_b.wait_for_selector("#bot-shield-box:not(.hidden)", timeout=10_000)
                page_b.wait_for_selector("#bot-shield-pin-row:not(.hidden)", timeout=10_000)

                # Wait briefly to confirm Bot Shield does NOT auto-start handshake
                page_b.wait_for_timeout(800)
                self.assertEqual(
                    b_qveil_posts_before_join,
                    [],
                    f"[{engine_name}] Bot Shield failed: handshake POST fired before Join click: {b_qveil_posts_before_join}",
                )
                self.assertTrue(
                    page_b.locator("#view-room").evaluate("el => el.classList.contains('hidden')"),
                    f"[{engine_name}] Context B entered room before Join click",
                )
                self.assertTrue(
                    page_a.locator("#view-room").evaluate("el => el.classList.contains('hidden')"),
                    f"[{engine_name}] Context A completed handshake before Context B clicked Join",
                )

                # Context B enters 6-digit PIN and clicks Join -> full WASM PQ mutual handshake
                b_joined = True
                page_b.fill("#bot-shield-pin-input", pin)
                page_b.click("#bot-shield-join-btn")

                page_a.wait_for_selector("#view-room:not(.hidden)", timeout=30_000)
                page_b.wait_for_selector("#view-room:not(.hidden)", timeout=30_000)

                # Verify matching 16-hex SAS code + PIN-bound badge + full PQ suite on both sides
                sas_a = (page_a.locator("#sas-code").text_content() or "").strip()
                sas_b = (page_b.locator("#sas-code").text_content() or "").strip()
                self.assertRegex(sas_a, r"^[0-9a-f]{16}$", f"[{engine_name}] bad SAS on A: {sas_a!r}")
                self.assertEqual(sas_a, sas_b, f"[{engine_name}] SAS mismatch A={sas_a!r} B={sas_b!r}")
                self.assertFalse(
                    page_a.locator("#pin-badge").evaluate("el => el.classList.contains('hidden')")
                )
                self.assertFalse(
                    page_b.locator("#pin-badge").evaluate("el => el.classList.contains('hidden')")
                )
                chat_a_sys = page_a.locator("#chat-log").text_content() or ""
                chat_b_sys = page_b.locator("#chat-log").text_content() or ""
                for suite_txt in ("X25519 + ML-KEM-1024 + HQC-256 + ML-DSA-87 + Ed25519", "Pairing PIN"):
                    self.assertIn(suite_txt, chat_a_sys)
                    self.assertIn(suite_txt, chat_b_sys)

                # Encrypted chat A -> B and B -> A
                msg_a = f"Quantum-safe secret from A ({engine_name}) :: {sas_a}"
                page_a.fill("#chat-input", msg_a)
                page_a.click("#send-btn")
                page_b.locator("#chat-log .msg.peer", has_text=msg_a).wait_for(timeout=15_000)

                msg_b = f"Quantum-safe ACK from B ({engine_name}) :: {sas_b}"
                page_b.fill("#chat-input", msg_b)
                page_b.click("#send-btn")
                page_a.locator("#chat-log .msg.peer", has_text=msg_b).wait_for(timeout=15_000)

                # Real multi-chunk binary file drop (1.5 MiB + 137 B = 4 chunks) with SHA-256 verification
                payload_bytes = os.urandom(FILE_DROP_BYTES)
                expected_sha256 = hashlib.sha256(payload_bytes).hexdigest()
                file_name = f"pq-drop-{engine_name}.bin"
                src_path = Path(self.temp_dir.name) / file_name
                src_path.write_bytes(payload_bytes)

                page_a.locator("#file-input").set_input_files(str(src_path))
                dl_link = page_b.locator(f'#chat-log a[download="{file_name}"]')
                dl_link.wait_for(timeout=45_000)
                page_b.locator("#chat-log", has_text="Per-Chunk SHA-256 Verified").wait_for(timeout=10_000)

                # Verify real browser download AND exact decrypted byte length + SHA-256
                with page_b.expect_download(timeout=20_000) as dl_info:
                    dl_link.click()
                download = dl_info.value
                self.assertEqual(download.suggested_filename, file_name)
                saved_path = Path(self.temp_dir.name) / f"received-{file_name}"
                download.save_as(str(saved_path))
                received_bytes = saved_path.read_bytes()
                self.assertEqual(
                    len(received_bytes),
                    len(payload_bytes),
                    f"[{engine_name}] downloaded byte length mismatch",
                )
                self.assertEqual(
                    hashlib.sha256(received_bytes).hexdigest(),
                    expected_sha256,
                    f"[{engine_name}] downloaded SHA-256 mismatch",
                )

                # Confirm sender received peer completion ACK
                page_a.locator("#chat-log", has_text=f"Peer verified & saved 100% of {file_name}").wait_for(
                    timeout=15_000
                )

                # Assert ZERO CSP / Console / Page Errors across Context A & Context B
                a_csp = page_a.evaluate("() => window.__cspViolations")
                b_csp = page_b.evaluate("() => window.__cspViolations")
                self.assertEqual(a_csp, [], f"[{engine_name}] Context A CSP violations: {a_csp}")
                self.assertEqual(b_csp, [], f"[{engine_name}] Context B CSP violations: {b_csp}")
                self.assertEqual(a_console_errs, [], f"[{engine_name}] Context A console errors: {a_console_errs}")
                self.assertEqual(b_console_errs, [], f"[{engine_name}] Context B console errors: {b_console_errs}")
                self.assertEqual(a_page_errs, [], f"[{engine_name}] Context A page errors: {a_page_errs}")
                self.assertEqual(b_page_errs, [], f"[{engine_name}] Context B page errors: {b_page_errs}")

                # ----------------------------------------------------------
                # 3. 3rd-Party Room Intrusion Test (Context C -> HTTP 403)
                # ----------------------------------------------------------
                ctx_c = browser.new_context()
                ctx_c.add_init_script(CSP_CAPTURE_INIT_SCRIPT)
                page_c = ctx_c.new_page()
                _, c_page_errs = _attach_error_collectors(page_c)

                c_qveil_post_statuses: list[int] = []

                def on_c_response(resp) -> None:
                    if resp.request.method == "POST" and "/api/qveil/" in resp.url:
                        c_qveil_post_statuses.append(resp.status)

                page_c.on("response", on_c_response)
                page_c.goto(invite_link, wait_until="networkidle")
                page_c.wait_for_selector("#crypto-pill.ok", timeout=20_000)
                page_c.wait_for_selector("#bot-shield-box:not(.hidden)", timeout=10_000)

                page_c.fill("#bot-shield-pin-input", pin)
                page_c.click("#bot-shield-join-btn")

                page_c.wait_for_function(
                    """() => {
                        const s = (document.getElementById('bot-shield-status')?.textContent || '').toLowerCase();
                        const p = (document.getElementById('crypto-pill')?.textContent || '').toLowerCase();
                        return s.includes('locked to 2') || p.includes('locked to 2') || s.includes('403');
                    }""",
                    timeout=20_000,
                )
                self.assertIn(
                    403,
                    c_qveil_post_statuses,
                    f"[{engine_name}] Expected 403 on Context C intrusion, got: {c_qveil_post_statuses}",
                )
                self.assertTrue(
                    page_c.locator("#view-room").evaluate("el => el.classList.contains('hidden')"),
                    f"[{engine_name}] Context C MUST NOT enter locked 2-party room",
                )

                # Also directly verify relay POST rejection for a 3rd senderId returns HTTP 403
                intrusion_req = urllib.request.Request(
                    f"{self.base_url}/api/qveil/relay",
                    data=json.dumps(
                        {
                            "roomId": room_id,
                            "senderId": "intruder-third-party",
                            "opaqueEnvelope": {"type": "hs2", "spoof": True},
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as http_err:
                    urllib.request.urlopen(intrusion_req, timeout=5)
                self.assertEqual(http_err.exception.code, 403)
                err_body = http_err.exception.read().decode("utf-8", errors="replace")
                self.assertIn("locked to 2", err_body.lower())

                c_csp = page_c.evaluate("() => window.__cspViolations")
                self.assertEqual(c_csp, [], f"[{engine_name}] Context C CSP violations: {c_csp}")
                self.assertEqual(c_page_errs, [], f"[{engine_name}] Context C uncaught page errors: {c_page_errs}")

            finally:
                for ctx in (ctx_c, ctx_b, ctx_a, ctx_whisper):
                    if ctx is not None:
                        try:
                            ctx.close()
                        except Exception:
                            pass
                browser.close()

    def test_chromium_full_pq_e2e(self) -> None:
        self._run_full_e2e_for_engine("chromium")

    def test_webkit_full_pq_e2e(self) -> None:
        self._run_full_e2e_for_engine("webkit")


if __name__ == "__main__":
    unittest.main(verbosity=2)
