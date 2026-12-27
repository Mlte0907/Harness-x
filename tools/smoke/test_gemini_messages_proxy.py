#!/usr/bin/env python3
"""Unit tests for tools/smoke/gemini_messages_proxy.py (M1.5-011, zero external network)."""

from __future__ import annotations

import http.client
import io
import json
import os
import signal
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
import urllib.error
import urllib.request

# Ensure tools/smoke is importable regardless of working directory.
_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import gemini_messages_proxy as proxy


class _FakeHttpResponse:
    """In-memory file-like HTTP response supporting readline(), read(), close(), status."""

    def __init__(self, body: bytes, status: int = 200) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.closed = False

    def readline(self, size: int = -1) -> bytes:
        return self._buf.readline(size)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def close(self) -> None:
        self.closed = True


def _parse_anthropic_sse(raw: bytes) -> list[tuple[str, dict]]:
    frames: list[tuple[str, dict]] = []
    event_name: str | None = None
    data_lines: list[str] = []
    for line in raw.decode("utf-8").splitlines():
        if line == "":
            if data_lines:
                payload = json.loads("\n".join(data_lines))
                assert event_name is not None, "SSE frame missing event: line"
                assert (
                    payload.get("type") == event_name
                ), f"SSE event `{event_name}` != json type `{payload.get('type')}`"
                frames.append((event_name, payload))
                event_name = None
                data_lines = []
            continue
        if line.startswith("event: "):
            event_name = line[len("event: ") :]
        elif line.startswith("data: "):
            data_lines.append(line[len("data: ") :])
    return frames


class TestRequestTranslation(unittest.TestCase):
    def test_translates_system_text_tools_tool_use_and_tool_result(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Workspace-relative path"},
                "flags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["path"],
            "additionalProperties": False,
        }
        inbound = {
            "model": "gemini-flash-lite-latest",
            "stream": True,
            "max_tokens": 4096,
            "temperature": 0.25,
            "stop_sequences": ["DONE", "HALT"],
            "system": "top sys\n\nhistory sys",
            "tools": [
                {
                    "name": "fs_read",
                    "description": "Read a file",
                    "input_schema": schema,
                }
            ],
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "read README"}]},
                {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "Calling tool"},
                        {
                            "type": "tool_use",
                            "id": "call_1",
                            "name": "fs_read",
                            "input": {"path": "README.md"},
                        },
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "call_1",
                            "content": [{"type": "text", "text": "hello world"}],
                        },
                        {"type": "text", "text": "extra user note"},
                    ],
                },
            ],
        }

        model, body = proxy.translate_anthropic_to_gemini(inbound)
        self.assertEqual(model, "gemini-flash-lite-latest")
        # maxOutputTokens strictly capped at 256
        self.assertEqual(body["generationConfig"]["maxOutputTokens"], 256)
        self.assertEqual(body["generationConfig"]["temperature"], 0.25)
        self.assertEqual(body["generationConfig"]["stopSequences"], ["DONE", "HALT"])
        self.assertEqual(
            body["systemInstruction"], {"parts": [{"text": "top sys\n\nhistory sys"}]}
        )

        # tools -> functionDeclarations with verbatim parameters
        self.assertEqual(len(body["tools"]), 1)
        decls = body["tools"][0]["functionDeclarations"]
        self.assertEqual(len(decls), 1)
        self.assertEqual(decls[0]["name"], "fs_read")
        self.assertEqual(decls[0]["description"], "Read a file")
        self.assertEqual(decls[0]["parameters"], schema)
        # Ensure deep copy (mutating input schema does not mutate output)
        schema["required"].append("mutated")
        self.assertEqual(decls[0]["parameters"]["required"], ["path"])

        # contents role & part mapping
        contents = body["contents"]
        self.assertEqual(len(contents), 3)
        self.assertEqual(
            contents[0], {"role": "user", "parts": [{"text": "read README"}]}
        )
        self.assertEqual(
            contents[1],
            {
                "role": "model",
                "parts": [
                    {"text": "Calling tool"},
                    {"functionCall": {"name": "fs_read", "args": {"path": "README.md"}}},
                ],
            },
        )
        self.assertEqual(
            contents[2],
            {
                "role": "user",
                "parts": [
                    {
                        "functionResponse": {
                            "name": "fs_read",
                            "response": {"content": "hello world"},
                        }
                    },
                    {"text": "extra user note"},
                ],
            },
        )

    def test_max_tokens_under_cap_and_error_tool_result_and_system_blocks(self) -> None:
        inbound = {
            "model": "gemini-2.5-flash",
            "max_tokens": 64,
            "system": [{"type": "text", "text": "sys A"}, {"type": "text", "text": "sys B"}],
            "messages": [
                {"role": "system", "content": "in-history sys"},
                {"role": "user", "content": "run cmd"},
                {
                    "role": "assistant",
                    "content": [
                        {"type": "tool_use", "id": "c1", "name": "shell", "input": {"cmd": "ls"}}
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "c1",
                            "content": "permission denied",
                            "is_error": True,
                        }
                    ],
                },
            ],
        }
        _, body = proxy.translate_anthropic_to_gemini(inbound)
        self.assertEqual(body["generationConfig"]["maxOutputTokens"], 64)
        self.assertEqual(
            body["systemInstruction"],
            {"parts": [{"text": "sys A\n\nsys B\n\nin-history sys"}]},
        )
        self.assertEqual(
            body["contents"][2]["parts"][0],
            {
                "functionResponse": {
                    "name": "shell",
                    "response": {"content": "permission denied", "is_error": True},
                }
            },
        )

    def test_rejects_invalid_model_stream_false_unknown_tool_and_bad_max_tokens(self) -> None:
        with self.assertRaises(proxy.TranslationError):
            proxy.translate_anthropic_to_gemini(
                {"model": "../evil", "messages": [{"role": "user", "content": "hi"}]}
            )
        with self.assertRaises(proxy.TranslationError):
            proxy.translate_anthropic_to_gemini(
                {
                    "model": "gemini-flash-lite-latest",
                    "stream": False,
                    "messages": [{"role": "user", "content": "hi"}],
                }
            )
        with self.assertRaises(proxy.TranslationError):
            proxy.translate_anthropic_to_gemini(
                {
                    "model": "gemini-flash-lite-latest",
                    "max_tokens": 0,
                    "messages": [{"role": "user", "content": "hi"}],
                }
            )
        with self.assertRaises(proxy.TranslationError):
            proxy.translate_anthropic_to_gemini(
                {
                    "model": "gemini-flash-lite-latest",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "tool_result", "tool_use_id": "missing", "content": "x"}
                            ],
                        }
                    ],
                }
            )
        with self.assertRaises(proxy.TranslationError):
            proxy.translate_anthropic_to_gemini(
                {
                    "model": "gemini-flash-lite-latest",
                    "messages": [
                        {
                            "role": "user",
                            "content": [{"type": "image", "source": {}}],
                        }
                    ],
                }
            )


class TestUpstreamUrlValidation(unittest.TestCase):
    def test_valid_and_invalid_urls(self) -> None:
        url = proxy.build_upstream_url("gemini-flash-lite-latest")
        self.assertEqual(
            url,
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-lite-latest:streamGenerateContent?alt=sse",
        )
        for bad in (
            "http://generativelanguage.googleapis.com/v1beta/models/gemini-flash-lite-latest:streamGenerateContent?alt=sse",
            "https://evil.example.com/v1beta/models/gemini-flash-lite-latest:streamGenerateContent?alt=sse",
            "https://generativelanguage.googleapis.com:8443/v1beta/models/gemini-flash-lite-latest:streamGenerateContent?alt=sse",
            "https://user:pass@generativelanguage.googleapis.com/v1beta/models/gemini-flash-lite-latest:streamGenerateContent?alt=sse",
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-lite-latest:streamGenerateContent?alt=sse&key=leak",
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        ):
            with self.assertRaises(proxy.ProxyError):
                proxy.validate_upstream_url(bad)


class TestResponseSseTranslation(unittest.TestCase):
    def test_streams_text_chunks_usage_and_end_turn(self) -> None:
        sse_bytes = (
            b": keepalive\n\n"
            b'data: {"responseId":"resp_01","candidates":[{"content":{"role":"model","parts":[{"text":"Hello "}]}}],"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":2,"cachedContentTokenCount":4}}\n\n'
            b'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"internal","thought":true},{"text":"world!"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":7,"cachedContentTokenCount":4}}\n\n'
        )
        translator = proxy.GeminiSseToAnthropicTranslator("gemini-flash-lite-latest")
        out_bytes = bytearray()
        for chunk in proxy.iter_sse_json_events(io.BytesIO(sse_bytes)):
            for etype, payload in translator.feed_chunk(chunk):
                out_bytes.extend(proxy.format_anthropic_sse_event(etype, payload))
        for etype, payload in translator.finalize():
            out_bytes.extend(proxy.format_anthropic_sse_event(etype, payload))

        frames = _parse_anthropic_sse(bytes(out_bytes))
        self.assertEqual(
            [name for name, _ in frames],
            [
                "message_start",
                "content_block_start",
                "content_block_delta",
                "content_block_delta",
                "content_block_stop",
                "message_delta",
                "message_stop",
            ],
        )
        self.assertEqual(frames[0][1]["message"]["id"], "resp_01")
        self.assertEqual(frames[0][1]["message"]["usage"]["input_tokens"], 12)
        self.assertEqual(frames[2][1]["delta"], {"type": "text_delta", "text": "Hello "})
        self.assertEqual(frames[3][1]["delta"], {"type": "text_delta", "text": "world!"})
        self.assertEqual(frames[5][1]["delta"]["stop_reason"], "end_turn")
        self.assertEqual(
            frames[5][1]["usage"],
            {"input_tokens": 12, "output_tokens": 7, "cache_read_input_tokens": 4},
        )

    def test_streams_text_plus_function_call_with_tool_use_stop_reason(self) -> None:
        sse_bytes = (
            b'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"Reading file"},{"functionCall":{"name":"fs_read","args":{"path":"a.txt"}}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":20,"candidatesTokenCount":11}}\n\n'
        )
        translator = proxy.GeminiSseToAnthropicTranslator(
            "gemini-flash-lite-latest", message_id="msg_fixed"
        )
        events = []
        for chunk in proxy.iter_sse_json_events(io.BytesIO(sse_bytes)):
            events.extend(translator.feed_chunk(chunk))
        events.extend(translator.finalize())

        self.assertEqual(
            [name for name, _ in events],
            [
                "message_start",
                "content_block_start",  # text 0
                "content_block_delta",  # text 0
                "content_block_stop",  # text 0
                "content_block_start",  # tool_use 1
                "content_block_delta",  # input_json_delta 1
                "content_block_stop",  # tool_use 1
                "message_delta",
                "message_stop",
            ],
        )
        tool_start = events[4][1]
        self.assertEqual(tool_start["index"], 1)
        self.assertEqual(tool_start["content_block"]["type"], "tool_use")
        self.assertEqual(tool_start["content_block"]["id"], "toolu_0001")
        self.assertEqual(tool_start["content_block"]["name"], "fs_read")
        self.assertEqual(tool_start["content_block"]["input"], {})
        self.assertEqual(
            events[5][1]["delta"],
            {"type": "input_json_delta", "partial_json": '{"path":"a.txt"}'},
        )
        self.assertEqual(events[7][1]["delta"]["stop_reason"], "tool_use")

    def test_maps_max_tokens_and_safety_refusal_and_empty_stream(self) -> None:
        # MAX_TOKENS
        t_max = proxy.GeminiSseToAnthropicTranslator("gemini-flash-lite-latest")
        events = t_max.feed_chunk(
            {
                "candidates": [
                    {
                        "content": {"parts": [{"text": "truncated"}]},
                        "finishReason": "MAX_TOKENS",
                    }
                ]
            }
        )
        events.extend(t_max.finalize())
        delta = [p for n, p in events if n == "message_delta"][0]
        self.assertEqual(delta["delta"]["stop_reason"], "max_tokens")

        # SAFETY refusal
        t_safe = proxy.GeminiSseToAnthropicTranslator("gemini-flash-lite-latest")
        events_safe = t_safe.feed_chunk(
            {"candidates": [{"finishReason": "SAFETY"}]}
        )
        events_safe.extend(t_safe.finalize())
        delta_safe = [p for n, p in events_safe if n == "message_delta"][0]
        self.assertEqual(delta_safe["delta"]["stop_reason"], "refusal")
        self.assertIn("SAFETY", delta_safe["delta"]["stop_details"]["explanation"])

        # Empty stream -> UpstreamStreamError
        t_empty = proxy.GeminiSseToAnthropicTranslator("gemini-flash-lite-latest")
        with self.assertRaises(proxy.UpstreamStreamError):
            t_empty.finalize()


class TestErrorRedactionAndAuth(unittest.TestCase):
    def test_redacts_secrets_and_truncates_error_messages(self) -> None:
        secret = "opaque-secret-value-998877"
        raw = (
            f"failed with {secret} and AIzaSyDummyKeyValue1234567890 "
            f"and hsurr:abc-123-def and sk-live-1234567890 "
            f"and Bearer super.secret.jwt and ?key=mykey123 "
            + ("X" * 500)
        )
        status, env = proxy.map_upstream_http_error(
            429,
            json.dumps({"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": raw}}).encode(),
            active_secrets=[secret],
        )
        self.assertEqual(status, 429)
        self.assertEqual(env["error"]["type"], "rate_limit_error")
        msg = env["error"]["message"]
        self.assertNotIn(secret, msg)
        self.assertNotIn("AIzaSyDummyKeyValue1234567890", msg)
        self.assertNotIn("hsurr:abc-123-def", msg)
        self.assertNotIn("sk-live-1234567890", msg)
        self.assertNotIn("super.secret.jwt", msg)
        self.assertNotIn("mykey123", msg)
        self.assertTrue(msg.endswith("...[truncated]"))
        self.assertLessEqual(len(msg), proxy.MAX_ERROR_MESSAGE_CHARS + 20)

    def test_auth_fail_closed_and_env_and_dynamic_connector(self) -> None:
        # Neither connector nor env -> fail-closed
        with self.assertRaises(proxy.AuthConfigError):
            proxy.AuthStrategy.from_config(credential_connector=None, env={})

        # Illegal whitespace/newline in GEMINI_API_KEY -> fail-closed
        with self.assertRaises(proxy.AuthConfigError):
            proxy.AuthStrategy.from_config(
                credential_connector=None, env={"GEMINI_API_KEY": "bad\r\nkey"}
            )

        # Env GEMINI_API_KEY -> injects x-goog-api-key
        env_auth = proxy.AuthStrategy.from_config(
            credential_connector=None, env={"GEMINI_API_KEY": "test-gemini-key-placeholder"}
        )
        req = urllib.request.Request(proxy.build_upstream_url("gemini-flash-lite-latest"))
        secrets = env_auth.apply(req, env={"GEMINI_API_KEY": "test-gemini-key-placeholder"})
        self.assertEqual(secrets, ["test-gemini-key-placeholder"])
        self.assertEqual(
            proxy._get_header_case_insensitive(req, "x-goog-api-key"),
            "test-gemini-key-placeholder",
        )

        # Dynamic connector module import via temporary mock file
        with tempfile.TemporaryDirectory() as tmpdir:
            mod_path = os.path.join(tmpdir, "dynamic_credentials.py")
            with open(mod_path, "w", encoding="utf-8") as fh:
                fh.write(
                    textwrap.dedent(
                        """\
                        def add_surrogate_to_request(request, credential_name, *, entry_name="access_token", allowed_hosts):
                            assert "generativelanguage.googleapis.com" in tuple(allowed_hosts)
                            if credential_name == "gemini-good":
                                request.add_header("x-goog-api-key", "hsurr:test-surrogate-001")
                            elif credential_name == "wrong-placement":
                                request.add_header("Authorization", "Bearer hsurr:wrong")
                            else:
                                raise RuntimeError("unknown connector")
                        """
                    )
                )

            good_auth = proxy.AuthStrategy.from_config(
                credential_connector="gemini-good",
                dynamic_credentials_path=mod_path,
            )
            req_good = urllib.request.Request(
                proxy.build_upstream_url("gemini-flash-lite-latest")
            )
            injected = good_auth.apply(req_good)
            self.assertEqual(injected, ["hsurr:test-surrogate-001"])
            self.assertEqual(
                proxy._get_header_case_insensitive(req_good, "x-goog-api-key"),
                "hsurr:test-surrogate-001",
            )

            # Wrong placement (Authorization instead of x-goog-api-key) -> fail-closed
            wrong_auth = proxy.AuthStrategy.from_config(
                credential_connector="wrong-placement",
                dynamic_credentials_path=mod_path,
            )
            req_wrong = urllib.request.Request(
                proxy.build_upstream_url("gemini-flash-lite-latest")
            )
            with self.assertRaises(proxy.AuthConfigError):
                wrong_auth.apply(req_wrong)

        # Missing dynamic_credentials.py -> fail-closed
        with self.assertRaises(proxy.AuthConfigError):
            proxy.AuthStrategy.from_config(
                credential_connector="gemini-good",
                dynamic_credentials_path="/nonexistent/path/dynamic_credentials.py",
            )

    def test_no_redirect_handler_rejects_3xx(self) -> None:
        handler = proxy.NoRedirectHandler()
        with self.assertRaises(proxy.RedirectRejectedError):
            handler.http_error_302(None, None, 302, "Found", {})
        with self.assertRaises(proxy.RedirectRejectedError):
            handler.redirect_request(None, None, 307, "Temp", {}, "https://evil.example/")

        opener = proxy.build_upstream_opener()
        redirect_handlers = [
            h for h in opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
        ]
        self.assertEqual(len(redirect_handlers), 1)
        self.assertIsInstance(redirect_handlers[0], proxy.NoRedirectHandler)
        https_handlers = [
            h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)
        ]
        self.assertEqual(len(https_handlers), 1)
        ctx = https_handlers[0]._context
        self.assertIsNotNone(ctx)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_empty_tool_input_and_empty_tool_result_list_and_inband_sse_error(self) -> None:
        inbound = {
            "model": "gemini-flash-lite-latest",
            "tools": [],
            "messages": [
                {"role": "user", "content": "ping"},
                {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": "t1", "name": "noop", "input": {}}],
                },
                {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": "t1", "content": []}],
                },
            ],
        }
        _, body = proxy.translate_anthropic_to_gemini(inbound)
        self.assertNotIn("tools", body)
        self.assertEqual(
            body["contents"][2]["parts"][0],
            {"functionResponse": {"name": "noop", "response": {"content": ""}}},
        )

        translator = proxy.GeminiSseToAnthropicTranslator("gemini-flash-lite-latest")
        with self.assertRaises(proxy.UpstreamStreamError) as ctx_err:
            translator.feed_chunk(
                {"error": {"code": 429, "message": "quota exceeded"}}
            )
        self.assertEqual(ctx_err.exception.status, 429)
        self.assertEqual(ctx_err.exception.error_type, "rate_limit_error")


class TestLoopbackProxyServer(unittest.TestCase):
    def _start_server(self, opener):
        auth = proxy.AuthStrategy.from_config(
            env={"GEMINI_API_KEY": "env-test-key-not-secret"}
        )
        server = proxy.GeminiMessagesProxyServer(
            port=0,
            auth_strategy=auth,
            upstream_opener=opener,
            env={"GEMINI_API_KEY": "env-test-key-not-secret"},
        )
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        return server, thread

    def test_method_path_body_limit_429_no_retry_redirect_and_sse_roundtrip(self) -> None:
        observed_requests: list[urllib.request.Request] = []
        mode = {"behavior": "sse"}

        def fake_open(req: urllib.request.Request, timeout: float = 60.0):
            observed_requests.append(req)
            if mode["behavior"] == "429":
                raise urllib.error.HTTPError(
                    req.full_url,
                    429,
                    "Too Many Requests",
                    {},
                    io.BytesIO(
                        b'{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota hit env-test-key-not-secret"}}'
                    ),
                )
            if mode["behavior"] == "redirect":
                raise proxy.RedirectRejectedError(302)
            sse_payload = (
                b'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"pong"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":1}}\n\n'
            )
            return _FakeHttpResponse(sse_payload, status=200)

        server, thread = self._start_server(fake_open)
        host, port = server.server_address
        self.assertEqual(host, "127.0.0.1")
        try:
            # 1. GET /v1/messages -> 405
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request("GET", "/v1/messages")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 405)
            resp.read()
            conn.close()

            # 2. POST /v1/other -> 404
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request("POST", "/v1/other", body=b"{}", headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 404)
            resp.read()
            conn.close()

            # 3. Oversized body (> 1 MiB) -> 413 without hitting upstream
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.putrequest("POST", "/v1/messages")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(proxy.MAX_REQUEST_BODY_BYTES + 1))
            conn.endheaders()
            resp = conn.getresponse()
            self.assertEqual(resp.status, 413)
            resp.read()
            conn.close()
            self.assertEqual(len(observed_requests), 0)

            # 4. Successful SSE roundtrip; inbound dummy key stripped, upstream key injected
            req_body = json.dumps(
                {
                    "model": "gemini-flash-lite-latest",
                    "stream": True,
                    "max_tokens": 1024,
                    "messages": [{"role": "user", "content": "ping"}],
                }
            ).encode("utf-8")
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request(
                "POST",
                "/v1/messages",
                body=req_body,
                headers={
                    "Content-Type": "application/json",
                    "x-api-key": "inbound-dummy-key-never-forward",
                },
            )
            resp = conn.getresponse()
            raw_sse = resp.read()
            self.assertEqual(resp.status, 200)
            self.assertIn("text/event-stream", resp.getheader("Content-Type", ""))
            conn.close()

            frames = _parse_anthropic_sse(raw_sse)
            self.assertEqual(
                [name for name, _ in frames],
                [
                    "message_start",
                    "content_block_start",
                    "content_block_delta",
                    "content_block_stop",
                    "message_delta",
                    "message_stop",
                ],
            )
            self.assertEqual(frames[2][1]["delta"]["text"], "pong")
            self.assertEqual(len(observed_requests), 1)
            sent_req = observed_requests[0]
            self.assertIsNone(proxy._get_header_case_insensitive(sent_req, "x-api-key"))
            self.assertEqual(
                proxy._get_header_case_insensitive(sent_req, "x-goog-api-key"),
                "env-test-key-not-secret",
            )
            sent_json = json.loads(sent_req.data.decode("utf-8"))
            self.assertEqual(sent_json["generationConfig"]["maxOutputTokens"], 256)

            # 5. Upstream 429 -> returns 429 immediately with NO retry and redacted secret
            mode["behavior"] = "429"
            before = len(observed_requests)
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request(
                "POST",
                "/v1/messages",
                body=req_body,
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            err_json = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 429)
            self.assertEqual(err_json["error"]["type"], "rate_limit_error")
            self.assertNotIn("env-test-key-not-secret", err_json["error"]["message"])
            self.assertEqual(len(observed_requests) - before, 1)
            conn.close()

            # 6. Upstream redirect -> 502 rejected
            mode["behavior"] = "redirect"
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request(
                "POST",
                "/v1/messages",
                body=req_body,
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            err_redir = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 502)
            self.assertIn("redirect", err_redir["error"]["message"].lower())
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_cli_ready_line_sigterm_and_fail_closed_wrappers(self) -> None:
        proxy_script = os.path.join(_THIS_DIR, "gemini_messages_proxy.py")
        smoke_script = os.path.join(_THIS_DIR, "run-gemini-smoke.sh")
        clean_env = {k: v for k, v in os.environ.items() if k != "GEMINI_API_KEY"}

        # 1. Proxy fails closed with exit 2 when neither connector nor GEMINI_API_KEY is set
        res_fail = subprocess.run(
            [sys.executable, proxy_script, "--port", "0"],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(res_fail.returncode, 2)
        self.assertEqual(res_fail.stdout.strip(), "")
        self.assertIn("fail-closed", res_fail.stderr)

        # 2. Proxy prints `READY <port>` with --port 0 and exits cleanly on SIGTERM
        env_with_key = dict(clean_env)
        env_with_key["GEMINI_API_KEY"] = "test-startup-placeholder-key"
        with subprocess.Popen(
            [sys.executable, "-u", proxy_script, "--port", "0"],
            env=env_with_key,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            try:
                assert proc.stdout is not None
                ready = proc.stdout.readline().strip()
                self.assertRegex(ready, r"^READY \d+$")
                port = int(ready.split()[1])
                self.assertGreater(port, 0)

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/v1/messages")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 405)
                resp.read()
                conn.close()
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
            self.assertEqual(proc.returncode, 0)

        # 3. run-gemini-smoke.sh fails closed without credentials (zero cargo/network)
        res_sh = subprocess.run(
            ["bash", smoke_script],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(res_sh.returncode, 2)
        self.assertIn("fail-closed", res_sh.stderr)

        # 4. run-gemini-smoke.sh rejects empty --credential-connector value
        res_sh_bad = subprocess.run(
            ["bash", smoke_script, "--credential-connector"],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(res_sh_bad.returncode, 2)
        self.assertIn("fail-closed", res_sh_bad.stderr)


if __name__ == "__main__":
    unittest.main()
