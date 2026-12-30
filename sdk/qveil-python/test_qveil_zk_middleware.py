import asyncio
import base64
import concurrent.futures
import hashlib
import json
import logging
import secrets
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

from qveil_zk_middleware import (
    MAX_VOUCHER_RESPONSE_BYTES,
    PUC_JOB_CLASS_INFERENCE_VERIFY,
    SSE_PAD_BLOCK_SIZE,
    SWARM_CHUNK_SIZE,
    QVeilASGIPrivateInferenceMiddleware,
    QVeilPrivateInferenceMiddleware,
    VoucherVerifyResult,
    _IncrementalSwarmOutputHasher,
    build_puc_inference_receipt,
    compute_inference_commitments,
    compute_puc_receipt_digest,
    compute_sha256_commitment,
    compute_swarm_merkle_root_blake2b,
    pad_sse_chunk,
    pad_sse_stream,
    sanitize_headers_for_zk_inference,
    validate_pq_session_header,
    verify_puc_receipt_headers,
    verify_qveil_voucher,
)


class _HighBacklogThreadingHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True
    allow_reuse_address = True


class _MockIssuerHandler(BaseHTTPRequestHandler):
    lock = threading.Lock()
    spent = set()

    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        key = body.get("preparedMessage", "")
        with self.lock:
            if key in self.spent or not body.get("signature"):
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"voucher already redeemed")
                return
            self.spent.add(key)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"valid": True, "epoch": body["epoch"], "nullifierHash": f"nul-{key[:8]}"}).encode())


class _ListLogHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(self.format(record))


def _make_voucher_header(nonce_tag: str) -> str:
    voucher = {
        "epoch": "2026-12",
        "preparedMessage": base64.b64encode(nonce_tag.encode("utf-8")).decode("ascii"),
        "signature": base64.b64encode(f"sig-{nonce_tag}".encode("utf-8")).decode("ascii"),
    }
    return base64.b64encode(json.dumps(voucher).encode("utf-8")).decode("ascii")


class TestQVeilPythonZKMiddleware(unittest.TestCase):
    def setUp(self):
        with _MockIssuerHandler.lock:
            _MockIssuerHandler.spent.clear()

    def test_verify_sanitize_and_sse_padding(self):
        srv = HTTPServer(("127.0.0.1", 0), _MockIssuerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            hdr = _make_voucher_header("nonce1")

            r1 = verify_qveil_voucher(url, hdr)
            self.assertTrue(r1.valid)
            self.assertEqual(r1.epoch, "2026-12")

            # Replay rejected
            r2 = verify_qveil_voucher(url, hdr)
            self.assertFalse(r2.valid)
            self.assertIn("redeemed", r2.error)

            # Header sanitization in strict privacy mode (default)
            clean = sanitize_headers_for_zk_inference({
                "Content-Type": "application/json",
                "X-Forwarded-For": "203.0.113.5",
                "X-Real-IP": "203.0.113.5",
                "Cookie": "secret=1",
                "User-Agent": "Tracker/1.0",
                "Origin": "https://tracker.example",
                "Referer": "https://tracker.example/page",
                "X-QVeil-Voucher": hdr,
                "X-QVeil-PUC-Receipt": "forged",
            })
            for forbidden in (
                "X-Forwarded-For",
                "X-Real-IP",
                "Cookie",
                "User-Agent",
                "Origin",
                "Referer",
                "X-QVeil-Voucher",
                "X-QVeil-PUC-Receipt",
            ):
                self.assertNotIn(forbidden, clean)
            self.assertEqual(clean["Content-Type"], "application/json")
            self.assertEqual(clean["X-QVeil-ZK-Verified"], "true")

            # Privacy mode disabled keeps User-Agent while still stripping voucher/auth headers
            non_priv = sanitize_headers_for_zk_inference(
                {"Content-Type": "application/json", "User-Agent": "SDK/2.0", "X-QVeil-Voucher": hdr},
                privacy_mode=False,
            )
            self.assertEqual(non_priv["User-Agent"], "SDK/2.0")
            self.assertNotIn("X-QVeil-Voucher", non_priv)

            # Uniform 256 B SSE token-length padding
            chunks = list(pad_sse_stream([
                'data: {"choices":[{"delta":{"content":"Hi"}}]}',
                'data: {"choices":[{"delta":{"content":" from Tsotchke Inference ZK!"}}]}',
                "data: [DONE]",
            ]))
            self.assertEqual(len(chunks), 3)
            for c in chunks:
                self.assertEqual(len(c) % SSE_PAD_BLOCK_SIZE, 0)
            self.assertEqual(len(pad_sse_chunk("data: x")) % SSE_PAD_BLOCK_SIZE, 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_deterministic_swarm_blake2b_and_sha256_commitments_multi_chunk(self):
        # Single-chunk payload (< 16 KiB): exact BLAKE2b-256(0x00 || payload)
        small = b'{"model":"tsotchke-q4","messages":[{"role":"user","content":"hello"}]}'
        expected_small_root = hashlib.blake2b(b"\x00" + small, digest_size=32).digest()
        self.assertEqual(compute_swarm_merkle_root_blake2b(small), expected_small_root)
        self.assertEqual(compute_sha256_commitment(small), hashlib.sha256(small).hexdigest())

        # Multi-chunk odd-count payload (3 chunks = 2 * 16 KiB + 512 B): tests 0x00 leaf, 0x01 node, 0x02 odd-promote!
        big = bytes((i * 31) % 251 for i in range(2 * SWARM_CHUNK_SIZE + 512))
        l0 = hashlib.blake2b(b"\x00" + big[:SWARM_CHUNK_SIZE], digest_size=32).digest()
        l1 = hashlib.blake2b(b"\x00" + big[SWARM_CHUNK_SIZE : 2 * SWARM_CHUNK_SIZE], digest_size=32).digest()
        l2 = hashlib.blake2b(b"\x00" + big[2 * SWARM_CHUNK_SIZE :], digest_size=32).digest()
        p0 = hashlib.blake2b(b"\x01" + l0 + l1, digest_size=32).digest()
        p1 = hashlib.blake2b(b"\x02" + l2, digest_size=32).digest()
        expected_big_root = hashlib.blake2b(b"\x01" + p0 + p1, digest_size=32).digest()

        self.assertEqual(compute_swarm_merkle_root_blake2b(big), expected_big_root)
        # Repeatability & avalanche
        c1 = compute_inference_commitments(small, big)
        c2 = compute_inference_commitments(small, big)
        self.assertEqual(c1, c2)
        mutated_big = bytearray(big)
        mutated_big[-1] ^= 0x01
        c3 = compute_inference_commitments(small, bytes(mutated_big))
        self.assertNotEqual(c1.output_root_hex, c3.output_root_hex)
        self.assertNotEqual(c1.output_sha256_hex, c3.output_sha256_hex)

        with self.assertRaises(ValueError):
            compute_swarm_merkle_root_blake2b(b"")

    def test_private_inference_chat_and_completions_zero_logging_and_tamper_rejection(self):
        issuer_srv = _HighBacklogThreadingHTTPServer(("127.0.0.1", 0), _MockIssuerHandler)
        issuer_thread = threading.Thread(target=issuer_srv.serve_forever, daemon=True)
        issuer_thread.start()
        issuer_url = f"http://127.0.0.1:{issuer_srv.server_address[1]}"

        worker_id = "aa" * 32
        pq_peer_id = "bb" * 32
        secret_prompt = "TOP-SECRET-USER-PROMPT-NEVER-LOG-884422"
        secret_completion = "TOP-SECRET-MODEL-RESPONSE-NEVER-LOG-113355"
        observed_headers = []

        def mock_openai_backend(path, hdrs, body):
            observed_headers.append(dict(hdrs))
            req_obj = json.loads(body.decode("utf-8"))
            if path == "/v1/chat/completions":
                resp = {
                    "id": "chatcmpl-zk-1",
                    "object": "chat.completion",
                    "model": req_obj["model"],
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": secret_completion}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 44, "total_tokens": 64},
                }
            else:
                resp = {
                    "id": "cmpl-zk-1",
                    "object": "text_completion",
                    "model": req_obj["model"],
                    "choices": [{"index": 0, "text": secret_completion, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 20, "total_tokens": 32},
                }
            return 200, {"Content-Type": "application/json"}, json.dumps(resp).encode("utf-8")

        mw = QVeilPrivateInferenceMiddleware(
            issuer_url=issuer_url,
            worker_id=worker_id,
            privacy_mode=True,
            require_voucher=True,
            require_pq_session=True,
        )

        # Capture middleware logs to PROVE raw prompt/response NEVER appear in logs!
        mw_logger = logging.getLogger("qveil.zk_middleware")
        log_handler = _ListLogHandler()
        mw_logger.addHandler(log_handler)
        mw_logger.setLevel(logging.DEBUG)

        try:
            # 1. Valid /v1/chat/completions with PQ session + blind voucher
            chat_body = json.dumps({
                "model": "tsotchke-q4",
                "messages": [{"role": "user", "content": secret_prompt}],
            }).encode("utf-8")
            status, resp_hdrs, resp_body = mw.process_request(
                "POST",
                "/v1/chat/completions",
                {
                    "Content-Type": "application/json",
                    "X-QVeil-Voucher": _make_voucher_header("chat-v1"),
                    "X-QVeil-PQ-Session": pq_peer_id + ".qveil",
                    "X-Forwarded-For": "198.51.100.99",
                    "X-Real-IP": "198.51.100.99",
                    "Cookie": "sid=supersecret",
                    "User-Agent": "EvilTracker/1.0",
                },
                chat_body,
                mock_openai_backend,
            )
            self.assertEqual(status, 200)
            self.assertEqual(len(observed_headers), 1)
            for forbidden in ("X-Forwarded-For", "X-Real-IP", "Cookie", "User-Agent", "X-QVeil-Voucher"):
                self.assertNotIn(forbidden, observed_headers[0])
            self.assertEqual(observed_headers[0]["X-QVeil-PQ-Session"], pq_peer_id)
            self.assertEqual(observed_headers[0]["X-QVeil-ZK-Verified"], "true")

            # Verify emitted PUC receipt & Merkle commitment headers cryptographically
            ok, reason, parsed_receipt = verify_puc_receipt_headers(chat_body, resp_body, resp_hdrs)
            self.assertTrue(ok, f"receipt verification failed: {reason}")
            self.assertEqual(parsed_receipt["jobClass"], PUC_JOB_CLASS_INFERENCE_VERIFY)
            self.assertEqual(parsed_receipt["computeUnits"], 64)
            self.assertEqual(parsed_receipt["workerId"], worker_id)

            # 2. Valid /v1/completions
            cmpl_body = json.dumps({"model": "tsotchke-q4", "prompt": secret_prompt}).encode("utf-8")
            status2, resp_hdrs2, resp_body2 = mw.process_request(
                "POST",
                "/v1/completions",
                {
                    "Content-Type": "application/json",
                    "X-QVeil-Voucher": _make_voucher_header("cmpl-v1"),
                    "X-QVeil-PQ-Session": pq_peer_id,
                    "X-Forwarded-For": "203.0.113.7",
                },
                cmpl_body,
                mock_openai_backend,
            )
            self.assertEqual(status2, 200)
            ok2, reason2, rec2 = verify_puc_receipt_headers(cmpl_body, resp_body2, resp_hdrs2)
            self.assertTrue(ok2, reason2)
            self.assertEqual(rec2["computeUnits"], 32)

            # 3. ZERO-LOG PRIVACY ASSERTION: neither secret prompt nor secret completion appears in logs or headers!
            all_logs = "\n".join(log_handler.messages)
            self.assertNotIn(secret_prompt, all_logs)
            self.assertNotIn(secret_completion, all_logs)
            all_hdr_text = json.dumps(resp_hdrs) + json.dumps(resp_hdrs2)
            self.assertNotIn(secret_prompt, all_hdr_text)
            self.assertNotIn(secret_completion, all_hdr_text)

            # 4. Tamper rejection checks on emitted PUC attestation headers!
            # 4a. 1-byte response body tamper -> rejected
            tampered_body = bytearray(resp_body)
            tampered_body[-2] ^= 0x01
            ok_t1, _, _ = verify_puc_receipt_headers(chat_body, bytes(tampered_body), resp_hdrs)
            self.assertFalse(ok_t1)

            # 4b. 1-byte prompt body tamper -> rejected
            tampered_req = bytearray(chat_body)
            tampered_req[5] ^= 0x01
            ok_t2, _, _ = verify_puc_receipt_headers(bytes(tampered_req), resp_body, resp_hdrs)
            self.assertFalse(ok_t2)

            # 4c. Tampered computeUnits inside X-QVeil-PUC-Receipt -> digest mismatch rejected!
            forged_hdrs = dict(resp_hdrs)
            forged_rec = json.loads(base64.b64decode(forged_hdrs["X-QVeil-PUC-Receipt"]).decode("utf-8"))
            forged_rec["computeUnits"] = 999999
            forged_hdrs["X-QVeil-PUC-Receipt"] = base64.b64encode(json.dumps(forged_rec).encode("utf-8")).decode("ascii")
            ok_t3, msg_t3, _ = verify_puc_receipt_headers(chat_body, resp_body, forged_hdrs)
            self.assertFalse(ok_t3)
            self.assertIn("digest mismatch", msg_t3)

            # 4d. Missing / malformed PQ session, missing voucher, replayed voucher, path traversal -> rejected!
            st_no_pq, _, _ = mw.process_request("POST", "/v1/chat/completions", {"X-QVeil-Voucher": _make_voucher_header("unused-1")}, chat_body, mock_openai_backend)
            self.assertEqual(st_no_pq, 401)
            st_bad_pq, _, _ = mw.process_request("POST", "/v1/chat/completions", {"X-QVeil-PQ-Session": "not-64-hex", "X-QVeil-Voucher": _make_voucher_header("unused-2")}, chat_body, mock_openai_backend)
            self.assertEqual(st_bad_pq, 403)
            st_replay, _, _ = mw.process_request("POST", "/v1/chat/completions", {"X-QVeil-PQ-Session": pq_peer_id, "X-QVeil-Voucher": _make_voucher_header("chat-v1")}, chat_body, mock_openai_backend)
            self.assertEqual(st_replay, 403)
            st_trav, _, _ = mw.process_request("POST", "/v1/chat/completions/../admin", {"X-QVeil-PQ-Session": pq_peer_id, "X-QVeil-Voucher": _make_voucher_header("unused-3")}, chat_body, mock_openai_backend)
            self.assertEqual(st_trav, 400)
            self.assertIsNone(validate_pq_session_header("zzzz"))
            self.assertEqual(validate_pq_session_header(pq_peer_id.upper() + ".qveil"), pq_peer_id)
        finally:
            mw_logger.removeHandler(log_handler)
            issuer_srv.shutdown()
            issuer_srv.server_close()

    def test_concurrent_http_inference_requests_and_replay_protection(self):
        issuer_srv = _HighBacklogThreadingHTTPServer(("127.0.0.1", 0), _MockIssuerHandler)
        issuer_thread = threading.Thread(target=issuer_srv.serve_forever, daemon=True)
        issuer_thread.start()
        issuer_url = f"http://127.0.0.1:{issuer_srv.server_address[1]}"

        worker_id = "cc" * 32
        pq_peer = "dd" * 32

        def echo_backend(path, hdrs, body):
            req = json.loads(body.decode("utf-8"))
            msg = req["messages"][0]["content"]
            resp = {
                "id": f"chatcmpl-{hashlib.sha256(body).hexdigest()[:10]}",
                "object": "chat.completion",
                "model": req["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": f"reply:{msg}"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 15, "total_tokens": 25},
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(resp).encode("utf-8")

        mw = QVeilPrivateInferenceMiddleware(
            issuer_url=issuer_url,
            worker_id=worker_id,
            privacy_mode=True,
            require_voucher=True,
            require_pq_session=True,
        )
        api_srv = mw.create_http_server(("127.0.0.1", 0), echo_backend)
        api_thread = threading.Thread(target=api_srv.serve_forever, daemon=True)
        api_thread.start()
        api_url = f"http://127.0.0.1:{api_srv.server_address[1]}/v1/chat/completions"

        try:
            def run_one(idx: int):
                req_body = json.dumps({
                    "model": "tsotchke-q4",
                    "messages": [{"role": "user", "content": f"concurrent-private-query-{idx}"}],
                }).encode("utf-8")
                req = urllib.request.Request(
                    api_url,
                    data=req_body,
                    headers={
                        "Content-Type": "application/json",
                        "X-QVeil-Voucher": _make_voucher_header(f"conc-{idx}-{secrets.token_hex(4)}"),
                        "X-QVeil-PQ-Session": pq_peer,
                        "X-Forwarded-For": f"198.51.100.{idx + 1}",
                        "Cookie": f"session={idx}",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10.0) as resp:
                    resp_body = resp.read()
                    resp_headers = dict(resp.headers.items())
                    ok, reason, rec = verify_puc_receipt_headers(req_body, resp_body, resp_headers)
                    return resp.status, ok, reason, rec["nonceHex"] if rec else ""

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(run_one, range(12)))

            self.assertEqual(len(results), 12)
            nonces = set()
            for status, ok, reason, nonce in results:
                self.assertEqual(status, 200)
                self.assertTrue(ok, reason)
                self.assertEqual(len(nonce), 32)
                nonces.add(nonce)
            self.assertEqual(len(nonces), 12)
            self.assertEqual(mw.stats["requests_served"], 12)
            self.assertEqual(mw.stats["tokens_metered"], 12 * 25)

            # Concurrent replay storm with the SAME voucher: strictly 1 succeeds (200), 7 fail (403)!
            shared_voucher = _make_voucher_header("shared-race-voucher")

            def race_one(_idx: int):
                req_body = json.dumps({
                    "model": "tsotchke-q4",
                    "messages": [{"role": "user", "content": "race"}],
                }).encode("utf-8")
                req = urllib.request.Request(
                    api_url,
                    data=req_body,
                    headers={
                        "Content-Type": "application/json",
                        "X-QVeil-Voucher": shared_voucher,
                        "X-QVeil-PQ-Session": pq_peer,
                    },
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=10.0) as resp:
                        return resp.status
                except urllib.error.HTTPError as exc:
                    return exc.code

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                codes = list(pool.map(race_one, range(8)))
            self.assertEqual(codes.count(200), 1, f"expected exactly 1 HTTP 200 in voucher race, got {codes}")
            self.assertEqual(codes.count(403), 7, f"expected 7 HTTP 403 in voucher race, got {codes}")
        finally:
            api_srv.shutdown()
            api_srv.server_close()
            issuer_srv.shutdown()
            issuer_srv.server_close()

    def test_puc_receipt_digest_parity_and_signer_hook(self):
        # Confirm deterministic BLAKE2b-256 digest & custom PQ receipt_signer hook
        worker_id = "11" * 32
        req_body = b'{"model":"tsotchke-q4","messages":[{"role":"user","content":"determinism"}]}'
        resp_body = b'{"id":"chatcmpl-det","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"total_tokens":42}}'

        seen_digests = []

        def fake_pq_signer(receipt_dict, digest_bytes):
            seen_digests.append(digest_bytes.hex())
            return {"unitRate": 10, "maxReward": 10000, "minQuorum": 2}

        r1, c1 = build_puc_inference_receipt(
            job_id="job-det-1",
            worker_id=worker_id,
            request_body=req_body,
            response_body=resp_body,
            compute_units=42,
            completed_at_unix=1798675200,
            deadline_ttl_sec=600,
            nonce_hex="00112233445566778899aabbccddeeff",
            receipt_signer=fake_pq_signer,
        )
        direct_digest = compute_puc_receipt_digest(
            job_id="job-det-1",
            worker_id=worker_id,
            job_class=PUC_JOB_CLASS_INFERENCE_VERIFY,
            input_merkle_root_hex=c1.input_root_hex,
            output_merkle_root_hex=c1.output_root_hex,
            compute_units=42,
            completed_at_unix=1798675200,
            deadline_unix=1798675800,
            nonce_hex="00112233445566778899aabbccddeeff",
        ).hex()
        self.assertEqual(r1["digestHex"], direct_digest)
        self.assertEqual(seen_digests[0], direct_digest)
        self.assertEqual(r1["unitRate"], 10)

    def test_verify_voucher_64kib_capped_body_and_error_reads(self):
        class _HostileIssuerHandler(BaseHTTPRequestHandler):
            mode = "huge_ok"

            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    _ = self.rfile.read(length)
                if self.mode == "huge_ok":
                    # 256 KiB valid-looking JSON payload — exceeds 64 KiB cap -> truncated -> fails closed
                    payload = b'{"valid":true,"epoch":"2026-12","pad":"' + (b"A" * (256 * 1024)) + b'"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    try:
                        self.wfile.write(payload)
                    except BrokenPipeError:
                        pass
                else:
                    # 256 KiB HTTP 403 error body — read MUST be capped to 64 KiB
                    err_body = b"E" * (256 * 1024)
                    self.send_response(403)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(err_body)))
                    self.end_headers()
                    try:
                        self.wfile.write(err_body)
                    except BrokenPipeError:
                        pass

        srv = HTTPServer(("127.0.0.1", 0), _HostileIssuerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            hdr = _make_voucher_header("hostile-cap")
            _HostileIssuerHandler.mode = "huge_ok"
            res_ok = verify_qveil_voucher(url, hdr)
            self.assertFalse(res_ok.valid)

            _HostileIssuerHandler.mode = "huge_err"
            res_err = verify_qveil_voucher(url, hdr)
            self.assertFalse(res_err.valid)
            self.assertEqual(len(res_err.error.encode("utf-8")), MAX_VOUCHER_RESPONSE_BYTES)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_asgi_get_returns_405_before_body_read(self):
        async def _run():
            receive_called = False
            app_called = False

            async def downstream_app(scope, receive, send):
                nonlocal app_called
                app_called = True

            async def receive():
                nonlocal receive_called
                receive_called = True
                return {"type": "http.request", "body": b"", "more_body": False}

            sent = []

            async def send(event):
                sent.append(event)

            mw = QVeilPrivateInferenceMiddleware(
                require_voucher=False,
                worker_id="22" * 32,
            )
            asgi = QVeilASGIPrivateInferenceMiddleware(downstream_app, mw)
            scope = {
                "type": "http",
                "method": "GET",
                "path": "/v1/chat/completions",
                "headers": [],
            }
            await asgi(scope, receive, send)
            self.assertFalse(receive_called, "GET should return 405 before reading request body")
            self.assertFalse(app_called)
            self.assertEqual(sent[0]["status"], 405)
            hdr_map = {k.lower(): v for k, v in sent[0]["headers"]}
            self.assertEqual(hdr_map.get(b"allow"), b"POST")
            self.assertIn(b"method not allowed", sent[1]["body"])

        asyncio.run(_run())

    def test_asgi_non_blocking_async_voucher_verification(self):
        async def _run():
            verify_threads = []

            def slow_blocking_verifier(vhdr: str) -> VoucherVerifyResult:
                verify_threads.append(threading.get_ident())
                time.sleep(0.12)
                return VoucherVerifyResult(valid=True, epoch="2026-12", nullifier_hash="nul-async")

            async def downstream_app(scope, receive, send):
                _ = await receive()
                body = b'{"id":"chatcmpl-nb","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"total_tokens":8}}'
                await send({
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                })
                await send({"type": "http.response.body", "body": body, "more_body": False})

            mw = QVeilPrivateInferenceMiddleware(
                require_voucher=True,
                voucher_verifier=slow_blocking_verifier,
                worker_id="33" * 32,
            )
            asgi = QVeilASGIPrivateInferenceMiddleware(downstream_app, mw)
            req_body = json.dumps({
                "model": "tsotchke-q4",
                "messages": [{"role": "user", "content": "nonblocking"}],
            }).encode("utf-8")

            sent = []

            async def receive():
                return {"type": "http.request", "body": req_body, "more_body": False}

            async def send(event):
                sent.append(event)

            ticks = 0

            async def ticker():
                nonlocal ticks
                for _ in range(5):
                    await asyncio.sleep(0.015)
                    ticks += 1

            scope = {
                "type": "http",
                "method": "POST",
                "path": "/v1/chat/completions",
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"x-qveil-voucher", _make_voucher_header("nb-1").encode("ascii")),
                ],
            }
            main_tid = threading.get_ident()
            t0 = time.monotonic()
            await asyncio.gather(asgi(scope, receive, send), ticker())
            elapsed = time.monotonic() - t0

            self.assertEqual(sent[0]["status"], 200)
            self.assertEqual(ticks, 5)
            # If the event loop had been blocked during the 0.12s sleep, ticker would have
            # waited until after the sleep and total elapsed would exceed ~0.19s.
            self.assertLess(elapsed, 0.185)
            self.assertEqual(len(verify_threads), 1)
            self.assertNotEqual(verify_threads[0], main_tid, "voucher verifier must run off the event loop thread")

        asyncio.run(_run())

    def test_asgi_streaming_sse_passthrough_and_incremental_hashers(self):
        # 1. Verify _IncrementalSwarmOutputHasher matches compute_swarm_merkle_root_blake2b across chunk counts (1..11)
        for num_chunks in (1, 2, 3, 5, 6, 7, 9, 11):
            blob = bytes((i * 17 + num_chunks) % 251 for i in range((num_chunks - 1) * SWARM_CHUNK_SIZE + 333))
            inc = _IncrementalSwarmOutputHasher()
            pos = 0
            step = 4099  # prime slice size crossing 16 KiB boundaries
            while pos < len(blob):
                inc.update(blob[pos : pos + step])
                pos += step
            got_root, got_sha, got_b2 = inc.finalize()
            self.assertEqual(got_root, compute_swarm_merkle_root_blake2b(blob).hex())
            self.assertEqual(got_sha, compute_sha256_commitment(blob))
            self.assertEqual(got_b2, hashlib.blake2b(blob, digest_size=32).hexdigest())

        # 2. Verify ASGI streaming SSE delivers chunks immediately (no full-stream buffering) with padding + hashing
        async def _run_sse(pad_sse: bool):
            chunk1_observed = asyncio.Event()
            sent_events = []

            async def sse_downstream(scope, receive, send):
                _ = await receive()
                await send({
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"text/event-stream; charset=utf-8")],
                })
                # Split first SSE event across two chunks to test incremental line assembly
                await send({
                    "type": "http.response.body",
                    "body": b'data: {"choices":[{"delta":',
                    "more_body": True,
                })
                await send({
                    "type": "http.response.body",
                    "body": b'{"content":"Hello"}}]}\n\n',
                    "more_body": True,
                })
                # Wait until client actually received chunk 1 BEFORE generating chunk 2 (proves zero full-stream buffering!)
                await asyncio.wait_for(chunk1_observed.wait(), timeout=2.0)
                await send({
                    "type": "http.response.body",
                    "body": b'data: {"choices":[{"delta":{"content":" world"}}]}\n\ndata: [DONE]\n\n',
                    "more_body": True,
                })
                await send({
                    "type": "http.response.body",
                    "body": b"",
                    "more_body": False,
                })

            async def client_send(event):
                sent_events.append(event)
                if event["type"] == "http.response.body" and b"Hello" in event.get("body", b""):
                    chunk1_observed.set()

            mw = QVeilPrivateInferenceMiddleware(
                require_voucher=False,
                worker_id="44" * 32,
                privacy_mode=True,
            )
            asgi = QVeilASGIPrivateInferenceMiddleware(sse_downstream, mw, pad_sse=pad_sse)
            req_body = json.dumps({
                "model": "tsotchke-q4",
                "stream": True,
                "messages": [{"role": "user", "content": "stream-test"}],
            }).encode("utf-8")

            async def receive():
                return {"type": "http.request", "body": req_body, "more_body": False}

            mw_logger = logging.getLogger("qveil.zk_middleware")
            log_handler = _ListLogHandler()
            mw_logger.addHandler(log_handler)
            mw_logger.setLevel(logging.INFO)
            try:
                scope = {
                    "type": "http",
                    "method": "POST",
                    "path": "/v1/chat/completions",
                    "headers": [(b"content-type", b"application/json")],
                }
                await asgi(scope, receive, client_send)
            finally:
                mw_logger.removeHandler(log_handler)

            self.assertTrue(chunk1_observed.is_set(), "chunk 1 must stream before downstream completes")
            self.assertEqual(sent_events[0]["type"], "http.response.start")
            self.assertEqual(sent_events[0]["status"], 200)
            hdrs = {k.lower(): v for k, v in sent_events[0]["headers"]}
            self.assertNotIn(b"content-length", hdrs)
            self.assertEqual(hdrs.get(b"x-qveil-streaming"), b"true")
            self.assertEqual(hdrs.get(b"x-qveil-zk-verified"), b"true")
            self.assertEqual(
                hdrs.get(b"x-qveil-input-root"),
                compute_swarm_merkle_root_blake2b(req_body).hex().encode("ascii"),
            )

            body_events = [e for e in sent_events if e["type"] == "http.response.body"]
            self.assertGreaterEqual(len(body_events), 3)
            self.assertFalse(body_events[-1].get("more_body", False))
            non_empty_bodies = [e["body"] for e in body_events if e.get("body")]
            all_emitted = b"".join(non_empty_bodies)
            self.assertIn(b"Hello", all_emitted)
            self.assertIn(b"world", all_emitted)
            self.assertIn(b"[DONE]", all_emitted)
            if pad_sse:
                for part in non_empty_bodies:
                    self.assertEqual(len(part) % SSE_PAD_BLOCK_SIZE, 0)

            expected_out_root = compute_swarm_merkle_root_blake2b(all_emitted).hex()
            expected_out_sha = compute_sha256_commitment(all_emitted)
            all_logs = "\n".join(log_handler.messages)
            self.assertIn(f"out_root={expected_out_root[:16]}", all_logs)
            self.assertIn(f"out_sha256={expected_out_sha[:16]}", all_logs)
            self.assertNotIn("stream-test", all_logs)
            self.assertNotIn("Hello", all_logs)
            self.assertEqual(mw.stats["requests_served"], 1)

        asyncio.run(_run_sse(pad_sse=True))
        asyncio.run(_run_sse(pad_sse=False))


if __name__ == "__main__":
    unittest.main()
