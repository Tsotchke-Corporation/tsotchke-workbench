import base64
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from qveil_zk_middleware import (
    SSE_PAD_BLOCK_SIZE,
    pad_sse_chunk,
    pad_sse_stream,
    sanitize_headers_for_zk_inference,
    verify_qveil_voucher,
)


class _MockIssuerHandler(BaseHTTPRequestHandler):
    spent = set()

    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        key = body.get("preparedMessage", "")
        if key in self.spent or not body.get("signature"):
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"voucher already redeemed")
            return
        self.spent.add(key)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"valid": True, "epoch": body["epoch"], "nullifierHash": "abc123"}).encode())


class TestQVeilPythonZKMiddleware(unittest.TestCase):
    def test_verify_sanitize_and_sse_padding(self):
        srv = HTTPServer(("127.0.0.1", 0), _MockIssuerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            voucher = {"epoch": "2026-12", "preparedMessage": "bm9uY2Ux", "signature": "c2lnMQ=="}
            hdr = base64.b64encode(json.dumps(voucher).encode()).decode()

            r1 = verify_qveil_voucher(url, hdr)
            self.assertTrue(r1.valid)
            self.assertEqual(r1.epoch, "2026-12")

            # Replay rejected
            r2 = verify_qveil_voucher(url, hdr)
            self.assertFalse(r2.valid)
            self.assertIn("redeemed", r2.error)

            # Header sanitization
            clean = sanitize_headers_for_zk_inference({
                "Content-Type": "application/json",
                "X-Forwarded-For": "203.0.113.5",
                "Cookie": "secret=1",
                "User-Agent": "Tracker/1.0",
                "X-QVeil-Voucher": hdr,
            })
            self.assertNotIn("X-Forwarded-For", clean)
            self.assertNotIn("Cookie", clean)
            self.assertNotIn("User-Agent", clean)
            self.assertNotIn("X-QVeil-Voucher", clean)
            self.assertEqual(clean["X-QVeil-ZK-Verified"], "true")

            # Uniform 256 B SSE token-length padding
            chunks = list(pad_sse_stream([
                'data: {"choices":[{"delta":{"content":"Hi"}}]}',
                'data: {"choices":[{"delta":{"content":" from Mothra ZK!"}}]}',
                "data: [DONE]",
            ]))
            self.assertEqual(len(chunks), 3)
            for c in chunks:
                self.assertEqual(len(c) % SSE_PAD_BLOCK_SIZE, 0)
            self.assertEqual(len(pad_sse_chunk("data: x")) % SSE_PAD_BLOCK_SIZE, 0)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
