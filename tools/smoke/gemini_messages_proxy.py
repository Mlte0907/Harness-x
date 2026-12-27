#!/usr/bin/env python3
"""Local loopback Anthropic Messages SSE <-> Gemini v1beta SSE translation proxy (M1.5-011).

Provenance:
- Own design (`own-design`, smoke tooling only; does not alter production Rust crates):
  - Bridges `harnessx --smoke-live` (`MessagesProvider` POST `/v1/messages` + Anthropic SSE)
    to Gemini native `v1beta` `streamGenerateContent?alt=sse`.
- Upstream DSH baseline (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
  - `upstream/dsh/packages/llm/llm-deepseek/src/serialize.ts` (Messages request wire schema)
  - `upstream/dsh/packages/llm/llm-deepseek/src/translate.ts` (Messages SSE event state machine)
  - `upstream/dsh/packages/llm/llm-deepseek/src/transport.ts` (error envelope & redaction)
  - `crates/harness-transport/src/{serialize,translate,error}.rs` (HarnessX Messages contract)
- Blood discipline (`upstream/blood-guide/packages.txt:15-30,103`, `AGENTS.md` §4-§6):
  - Pure Python 3 standard library (zero third-party dependencies).
  - Hard-bound to `127.0.0.1`, accepts ONLY `POST /v1/messages`, request body <= 1 MiB,
    `maxOutputTokens` capped at 256, upstream pinned to
    `https://generativelanguage.googleapis.com/v1beta/models/{model}:streamGenerateContent?alt=sse`,
    strict TLS verification, redirects refused, zero retries on 429, fail-closed auth,
    redacted/truncated errors, never logs inbound keys or raw request/response bodies.
"""

from __future__ import annotations

import argparse
import copy
from dataclasses import dataclass
import http.server
import importlib.util
import io
import json
import math
import os
import re
import signal
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Iterable, Iterator, Sequence


BIND_HOST = "127.0.0.1"
ALLOWED_PATH = "/v1/messages"

GEMINI_SCHEME = "https"
GEMINI_HOST = "generativelanguage.googleapis.com"
GEMINI_PATH_PREFIX = "/v1beta/models/"
GEMINI_PATH_SUFFIX = ":streamGenerateContent"
GEMINI_QUERY = "alt=sse"
GEMINI_URL_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:streamGenerateContent?alt=sse"
)

DYNAMIC_CREDENTIALS_MODULE_PATH = (
    "/opt/muse/skills/custom-connector-setup/bin/dynamic_credentials.py"
)

MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MiB
MAX_OUTPUT_TOKENS_CAP = 256
MAX_UPSTREAM_ERROR_BODY_BYTES = 64 * 1024
MAX_SSE_EVENT_BYTES = 4 * 1024 * 1024
MAX_ERROR_MESSAGE_CHARS = 300
DEFAULT_UPSTREAM_TIMEOUT_SECS = 60.0
MIN_UPSTREAM_TIMEOUT_SECS = 1.0
MAX_UPSTREAM_TIMEOUT_SECS = 300.0

_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bAIza[0-9A-Za-z_-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"\bhsurr:[A-Za-z0-9._:-]+"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"), "[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 [REDACTED]"),
    (
        re.compile(
            r"(?i)\b(x-goog-api-key|x-api-key|api[_-]?key|authorization|token|secret)"
            r"(\s*[:=]\s*)([^\s,;\"'&}\]]+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"([?&](?:key|api_key|token)=)[^&\s\"']+"), r"\1[REDACTED]"),
)

_REFUSAL_FINISH_REASONS = frozenset(
    {
        "SAFETY",
        "RECITATION",
        "BLOCKLIST",
        "PROHIBITED_CONTENT",
        "SPII",
        "IMAGE_SAFETY",
    }
)


class ProxyError(Exception):
    """Structured proxy error with HTTP status and Anthropic error type."""

    def __init__(self, status: int, error_type: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.error_type = error_type
        self.message = message


class AuthConfigError(ProxyError):
    """Fail-closed authentication configuration or surrogate injection failure."""

    def __init__(self, message: str) -> None:
        super().__init__(401, "authentication_error", message)


class TranslationError(ProxyError):
    """Invalid inbound Anthropic Messages payload."""

    def __init__(self, message: str) -> None:
        super().__init__(400, "invalid_request_error", message)


class RedirectRejectedError(ProxyError):
    """Raised whenever an upstream HTTP redirect (3xx) is encountered."""

    def __init__(self, status_code: int) -> None:
        super().__init__(
            502,
            "api_error",
            f"Upstream HTTP redirect ({status_code}) rejected",
        )
        self.redirect_status = status_code


class UpstreamStreamError(ProxyError):
    """Raised when an upstream SSE stream is malformed, truncated, or signals an error."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 502,
        error_type: str = "api_error",
    ) -> None:
        super().__init__(status, error_type, message)


def sanitize_and_truncate(
    raw: str,
    *,
    active_secrets: Iterable[str] = (),
    max_chars: int = MAX_ERROR_MESSAGE_CHARS,
) -> str:
    """Scrub literal secrets and common credential patterns, then truncate safely."""
    text = raw
    for secret in active_secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    for pattern, repl in _REDACTION_PATTERNS:
        text = pattern.sub(repl, text)
    # Normalize CR/LF into single spaces so error strings stay single-line and header-safe.
    text = re.sub(r"[\r\n\t]+", " ", text).strip()
    if max_chars <= 0:
        return ""
    if len(text) > max_chars:
        return text[:max_chars] + "...[truncated]"
    return text


def anthropic_error_type_for_status(status: int) -> str:
    """Map an HTTP status code to an Anthropic Messages error.type value."""
    if status == 400 or status in (405, 411, 413, 422):
        return "invalid_request_error"
    if status == 401:
        return "authentication_error"
    if status == 403:
        return "permission_error"
    if status == 404:
        return "not_found_error"
    if status == 429:
        return "rate_limit_error"
    if status in (503, 529):
        return "overloaded_error"
    return "api_error"


def build_anthropic_error_envelope(
    status: int,
    message: str,
    *,
    error_type: str | None = None,
    active_secrets: Iterable[str] = (),
) -> dict[str, Any]:
    """Construct a redacted Anthropic-compatible error JSON body."""
    resolved_type = error_type or anthropic_error_type_for_status(status)
    clean_message = sanitize_and_truncate(
        message or f"Request failed ({status})",
        active_secrets=active_secrets,
    )
    return {
        "type": "error",
        "error": {
            "type": resolved_type,
            "message": clean_message,
        },
    }


def map_upstream_http_error(
    status: int,
    raw_body: bytes,
    *,
    active_secrets: Iterable[str] = (),
) -> tuple[int, dict[str, Any]]:
    """Map an upstream Gemini non-2xx HTTP response to a redacted Anthropic error envelope."""
    detail = ""
    if raw_body:
        text = raw_body[:MAX_UPSTREAM_ERROR_BODY_BYTES].decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
            err_obj = parsed["error"]
            err_msg = err_obj.get("message")
            err_status = err_obj.get("status")
            if isinstance(err_msg, str) and err_msg.strip():
                if isinstance(err_status, str) and err_status.strip():
                    detail = f"Gemini upstream ({status} {err_status.strip()}): {err_msg.strip()}"
                else:
                    detail = f"Gemini upstream ({status}): {err_msg.strip()}"
        if not detail:
            snippet = text.strip()
            detail = (
                f"Gemini upstream HTTP {status}: {snippet}"
                if snippet
                else f"Gemini upstream HTTP {status}"
            )
    else:
        detail = f"Gemini upstream HTTP {status}"

    out_status = status if 400 <= status <= 599 else 502
    return (
        out_status,
        build_anthropic_error_envelope(
            out_status,
            detail,
            active_secrets=active_secrets,
        ),
    )


def validate_model_name(model: Any) -> str:
    """Validate model id strictly to prevent path traversal or query injection."""
    if not isinstance(model, str):
        raise TranslationError("field `model` must be a non-empty string")
    trimmed = model.strip()
    if not _MODEL_RE.fullmatch(trimmed):
        raise TranslationError(
            "field `model` must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
        )
    return trimmed


def build_upstream_url(model: str) -> str:
    """Build and strictly validate the pinned Gemini streamGenerateContent SSE URL."""
    safe_model = validate_model_name(model)
    url = GEMINI_URL_TEMPLATE.format(model=safe_model)
    validate_upstream_url(url)
    return url


def validate_upstream_url(url: str) -> None:
    """Assert that an outbound URL targets ONLY Gemini v1beta streamGenerateContent over HTTPS."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != GEMINI_SCHEME:
        raise ProxyError(500, "api_error", "Refused non-HTTPS upstream URL")
    if parsed.hostname != GEMINI_HOST:
        raise ProxyError(500, "api_error", "Refused upstream host outside Gemini allowlist")
    if parsed.port is not None:
        raise ProxyError(500, "api_error", "Refused upstream URL with explicit port")
    if parsed.username is not None or parsed.password is not None:
        raise ProxyError(500, "api_error", "Refused upstream URL with userinfo")
    if parsed.query != GEMINI_QUERY or parsed.fragment != "":
        raise ProxyError(500, "api_error", "Refused upstream URL with unexpected query or fragment")
    if not (
        parsed.path.startswith(GEMINI_PATH_PREFIX)
        and parsed.path.endswith(GEMINI_PATH_SUFFIX)
    ):
        raise ProxyError(500, "api_error", "Refused upstream URL outside streamGenerateContent path")
    model_part = parsed.path[len(GEMINI_PATH_PREFIX) : -len(GEMINI_PATH_SUFFIX)]
    if not _MODEL_RE.fullmatch(model_part):
        raise ProxyError(500, "api_error", "Refused upstream URL with invalid model segment")


def _extract_system_text(raw_system: Any) -> str:
    if raw_system is None:
        return ""
    if isinstance(raw_system, str):
        return raw_system.strip()
    if isinstance(raw_system, list):
        parts: list[str] = []
        for idx, block in enumerate(raw_system):
            if not isinstance(block, dict):
                raise TranslationError(f"system[{idx}] must be an object")
            if block.get("type") != "text" or not isinstance(block.get("text"), str):
                raise TranslationError(f"system[{idx}] only supports text blocks")
            text = block["text"].strip()
            if text:
                parts.append(text)
        return "\n\n".join(parts)
    raise TranslationError("field `system` must be a string or list of text blocks")


def _extract_tool_result_text(raw_content: Any) -> str:
    if raw_content is None:
        return ""
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list):
        texts: list[str] = []
        for idx, item in enumerate(raw_content):
            if not isinstance(item, dict):
                raise TranslationError(f"tool_result.content[{idx}] must be an object")
            if item.get("type") != "text" or not isinstance(item.get("text"), str):
                raise TranslationError(
                    f"tool_result.content[{idx}] only supports text blocks"
                )
            texts.append(item["text"])
        return "\n".join(texts)
    raise TranslationError("tool_result.content must be a string or list of text blocks")


def _append_content(
    contents: list[dict[str, Any]], role: str, parts: list[dict[str, Any]]
) -> None:
    if not parts:
        return
    if contents and contents[-1]["role"] == role:
        contents[-1]["parts"].extend(parts)
    else:
        contents.append({"role": role, "parts": parts})


def translate_anthropic_to_gemini(
    payload: Any,
    *,
    max_output_tokens_cap: int = MAX_OUTPUT_TOKENS_CAP,
) -> tuple[str, dict[str, Any]]:
    """Translate an Anthropic Messages JSON body into `(model, gemini_body)`."""
    if not isinstance(payload, dict):
        raise TranslationError("request body must be a JSON object")

    model = validate_model_name(payload.get("model"))

    stream = payload.get("stream", True)
    if not isinstance(stream, bool):
        raise TranslationError("field `stream` must be a boolean")
    if not stream:
        raise TranslationError("only `stream: true` is supported by this smoke proxy")

    raw_max_tokens = payload.get("max_tokens")
    if raw_max_tokens is None:
        effective_max_tokens = max_output_tokens_cap
    else:
        if (
            not isinstance(raw_max_tokens, int)
            or isinstance(raw_max_tokens, bool)
            or raw_max_tokens < 1
        ):
            raise TranslationError("field `max_tokens` must be a positive integer")
        effective_max_tokens = min(raw_max_tokens, max_output_tokens_cap)

    generation_config: dict[str, Any] = {"maxOutputTokens": effective_max_tokens}

    if "temperature" in payload and payload["temperature"] is not None:
        temp = payload["temperature"]
        if (
            isinstance(temp, bool)
            or not isinstance(temp, (int, float))
            or not math.isfinite(float(temp))
            or float(temp) < 0.0
            or float(temp) > 2.0
        ):
            raise TranslationError("field `temperature` must be a finite number in [0.0, 2.0]")
        generation_config["temperature"] = float(temp)

    if "stop_sequences" in payload and payload["stop_sequences"] is not None:
        stop_seqs = payload["stop_sequences"]
        if not isinstance(stop_seqs, list) or not all(
            isinstance(item, str) for item in stop_seqs
        ):
            raise TranslationError("field `stop_sequences` must be a list of strings")
        if stop_seqs:
            generation_config["stopSequences"] = list(stop_seqs)

    system_parts: list[str] = []
    top_system = _extract_system_text(payload.get("system"))
    if top_system:
        system_parts.append(top_system)

    raw_messages = payload.get("messages")
    if not isinstance(raw_messages, list) or len(raw_messages) == 0:
        raise TranslationError("field `messages` must be a non-empty list")

    contents: list[dict[str, Any]] = []
    tool_use_names: dict[str, str] = {}

    for msg_idx, msg in enumerate(raw_messages):
        if not isinstance(msg, dict):
            raise TranslationError(f"messages[{msg_idx}] must be an object")
        role = msg.get("role")
        raw_content = msg.get("content")

        if role == "system":
            sys_text = _extract_system_text(raw_content)
            if sys_text:
                system_parts.append(sys_text)
            continue

        if role not in ("user", "assistant"):
            raise TranslationError(f"messages[{msg_idx}] has unsupported role `{role}`")

        gemini_role = "user" if role == "user" else "model"

        if isinstance(raw_content, str):
            parts = [{"text": raw_content}] if raw_content else []
            _append_content(contents, gemini_role, parts)
            continue

        if not isinstance(raw_content, list):
            raise TranslationError(
                f"messages[{msg_idx}].content must be a string or list of content blocks"
            )

        parts = []
        for blk_idx, block in enumerate(raw_content):
            if not isinstance(block, dict):
                raise TranslationError(
                    f"messages[{msg_idx}].content[{blk_idx}] must be an object"
                )
            btype = block.get("type")

            if btype == "text":
                text = block.get("text")
                if not isinstance(text, str):
                    raise TranslationError(
                        f"messages[{msg_idx}].content[{blk_idx}].text must be a string"
                    )
                if text:
                    parts.append({"text": text})
            elif btype == "tool_use":
                if role != "assistant":
                    raise TranslationError(
                        f"messages[{msg_idx}].content[{blk_idx}] tool_use is only allowed in assistant messages"
                    )
                call_id = block.get("id")
                name = block.get("name")
                tool_input = block.get("input", {})
                if not isinstance(call_id, str) or not call_id.strip():
                    raise TranslationError(
                        f"messages[{msg_idx}].content[{blk_idx}] tool_use requires non-empty string `id`"
                    )
                if not isinstance(name, str) or not name.strip():
                    raise TranslationError(
                        f"messages[{msg_idx}].content[{blk_idx}] tool_use requires non-empty string `name`"
                    )
                if tool_input is None:
                    tool_input = {}
                if not isinstance(tool_input, dict):
                    raise TranslationError(
                        f"messages[{msg_idx}].content[{blk_idx}] tool_use `input` must be a JSON object"
                    )
                tool_use_names[call_id] = name
                parts.append(
                    {
                        "functionCall": {
                            "name": name,
                            "args": copy.deepcopy(tool_input),
                        }
                    }
                )
            elif btype == "tool_result":
                if role != "user":
                    raise TranslationError(
                        f"messages[{msg_idx}].content[{blk_idx}] tool_result is only allowed in user messages"
                    )
                tool_use_id = block.get("tool_use_id")
                if not isinstance(tool_use_id, str) or not tool_use_id.strip():
                    raise TranslationError(
                        f"messages[{msg_idx}].content[{blk_idx}] tool_result requires non-empty `tool_use_id`"
                    )
                fn_name = tool_use_names.get(tool_use_id)
                if fn_name is None:
                    explicit_name = block.get("name")
                    if isinstance(explicit_name, str) and explicit_name.strip():
                        fn_name = explicit_name.strip()
                    else:
                        raise TranslationError(
                            f"messages[{msg_idx}].content[{blk_idx}] tool_result references unknown tool_use_id `{tool_use_id}`"
                        )
                result_text = _extract_tool_result_text(block.get("content"))
                response_obj: dict[str, Any] = {"content": result_text}
                if block.get("is_error") is True:
                    response_obj["is_error"] = True
                parts.append(
                    {
                        "functionResponse": {
                            "name": fn_name,
                            "response": response_obj,
                        }
                    }
                )
            else:
                raise TranslationError(
                    f"messages[{msg_idx}].content[{blk_idx}] unsupported block type `{btype}`"
                )

        _append_content(contents, gemini_role, parts)

    if not contents:
        raise TranslationError("request must contain at least one non-empty message")

    gemini_body: dict[str, Any] = {
        "contents": contents,
        "generationConfig": generation_config,
    }

    if system_parts:
        gemini_body["systemInstruction"] = {
            "parts": [{"text": "\n\n".join(system_parts)}]
        }

    if "tools" in payload and payload["tools"] is not None:
        raw_tools = payload["tools"]
        if not isinstance(raw_tools, list):
            raise TranslationError("field `tools` must be a list")
        if raw_tools:
            declarations: list[dict[str, Any]] = []
            for idx, tool in enumerate(raw_tools):
                if not isinstance(tool, dict):
                    raise TranslationError(f"tools[{idx}] must be an object")
                name = tool.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise TranslationError(f"tools[{idx}] requires non-empty string `name`")
                decl: dict[str, Any] = {"name": name}
                desc = tool.get("description")
                if desc is not None:
                    if not isinstance(desc, str):
                        raise TranslationError(f"tools[{idx}].description must be a string")
                    decl["description"] = desc
                schema = tool.get("input_schema")
                if schema is not None:
                    if not isinstance(schema, dict):
                        raise TranslationError(
                            f"tools[{idx}].input_schema must be a JSON object"
                        )
                    # Pass JSON Schema parameters through verbatim without mutating keys.
                    decl["parameters"] = copy.deepcopy(schema)
                declarations.append(decl)
            gemini_body["tools"] = [{"functionDeclarations": declarations}]

    return model, gemini_body


def format_anthropic_sse_event(event_type: str, payload: dict[str, Any]) -> bytes:
    """Format one Anthropic Messages SSE frame with matching `event:` and JSON `type`."""
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return f"event: {event_type}\ndata: {encoded}\n\n".encode("utf-8")


def map_finish_reason(
    finish_reason: str | None,
    *,
    saw_tool_use: bool,
    block_reason: str | None = None,
    has_content: bool = False,
) -> tuple[str, dict[str, str] | None]:
    """Map Gemini finishReason + tool-call state to Anthropic `(stop_reason, stop_details)`."""
    if block_reason and not saw_tool_use and not has_content:
        return ("refusal", {"explanation": f"Gemini prompt blocked: {block_reason}"})
    if finish_reason == "MAX_TOKENS":
        return ("max_tokens", None)
    if saw_tool_use:
        return ("tool_use", None)
    if finish_reason in _REFUSAL_FINISH_REASONS:
        return ("refusal", {"explanation": f"Gemini finishReason={finish_reason}"})
    return ("end_turn", None)


class GeminiSseToAnthropicTranslator:
    """Incremental state machine translating Gemini SSE JSON chunks to Anthropic SSE events."""

    def __init__(self, model: str, *, message_id: str | None = None) -> None:
        self.model = model
        self.message_id = message_id or f"msg_{uuid.uuid4().hex[:24]}"
        self.started = False
        self.finished = False
        self.seen_any_chunk = False
        self.next_block_index = 0
        self.open_text_index: int | None = None
        self.saw_tool_use = False
        self.tool_call_seq = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.cache_read_tokens: int | None = None
        self.finish_reason: str | None = None
        self.block_reason: str | None = None

    def _current_usage(self) -> dict[str, int]:
        usage: dict[str, int] = {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
        }
        if self.cache_read_tokens is not None:
            usage["cache_read_input_tokens"] = self.cache_read_tokens
        return usage

    def _update_usage(self, meta: Any) -> None:
        if not isinstance(meta, dict):
            return
        prompt_tokens = meta.get("promptTokenCount")
        if (
            isinstance(prompt_tokens, int)
            and not isinstance(prompt_tokens, bool)
            and prompt_tokens >= 0
        ):
            self.input_tokens = prompt_tokens
        cand_tokens = meta.get("candidatesTokenCount")
        if (
            isinstance(cand_tokens, int)
            and not isinstance(cand_tokens, bool)
            and cand_tokens >= 0
        ):
            self.output_tokens = cand_tokens
        cached_tokens = meta.get("cachedContentTokenCount")
        if (
            isinstance(cached_tokens, int)
            and not isinstance(cached_tokens, bool)
            and cached_tokens >= 0
        ):
            self.cache_read_tokens = cached_tokens

    def _ensure_started(self, events: list[tuple[str, dict[str, Any]]]) -> None:
        if self.started:
            return
        events.append(
            (
                "message_start",
                {
                    "type": "message_start",
                    "message": {
                        "id": self.message_id,
                        "type": "message",
                        "role": "assistant",
                        "model": self.model,
                        "content": [],
                        "stop_reason": None,
                        "stop_sequence": None,
                        "usage": self._current_usage(),
                    },
                },
            )
        )
        self.started = True

    def _close_open_text(self, events: list[tuple[str, dict[str, Any]]]) -> None:
        if self.open_text_index is None:
            return
        events.append(
            (
                "content_block_stop",
                {
                    "type": "content_block_stop",
                    "index": self.open_text_index,
                },
            )
        )
        self.open_text_index = None

    def feed_chunk(self, chunk: Any) -> list[tuple[str, dict[str, Any]]]:
        """Consume one decoded Gemini SSE JSON object and return emitted Anthropic events."""
        if self.finished:
            raise UpstreamStreamError("received Gemini chunk after stream finalization")
        if not isinstance(chunk, dict):
            raise UpstreamStreamError("Gemini SSE event payload must be a JSON object")

        if "error" in chunk and isinstance(chunk["error"], dict):
            err_obj = chunk["error"]
            err_code = err_obj.get("code")
            http_status = (
                err_code
                if isinstance(err_code, int) and 400 <= err_code <= 599
                else 502
            )
            err_msg = err_obj.get("message")
            msg_str = err_msg if isinstance(err_msg, str) and err_msg.strip() else "upstream stream error"
            raise UpstreamStreamError(
                msg_str,
                status=http_status,
                error_type=anthropic_error_type_for_status(http_status),
            )

        self.seen_any_chunk = True

        resp_id = chunk.get("responseId")
        if (
            not self.started
            and isinstance(resp_id, str)
            and _SAFE_ID_RE.fullmatch(resp_id)
        ):
            self.message_id = resp_id

        self._update_usage(chunk.get("usageMetadata"))

        prompt_feedback = chunk.get("promptFeedback")
        if isinstance(prompt_feedback, dict):
            block_reason = prompt_feedback.get("blockReason")
            if isinstance(block_reason, str) and block_reason.strip():
                self.block_reason = block_reason.strip()

        events: list[tuple[str, dict[str, Any]]] = []
        self._ensure_started(events)

        candidates = chunk.get("candidates")
        if isinstance(candidates, list) and candidates:
            cand = candidates[0]
            if isinstance(cand, dict):
                content = cand.get("content")
                if isinstance(content, dict) and isinstance(content.get("parts"), list):
                    for part in content["parts"]:
                        if not isinstance(part, dict):
                            continue
                        if part.get("thought") is True:
                            continue
                        if "text" in part and isinstance(part["text"], str):
                            text = part["text"]
                            if text:
                                if self.open_text_index is None:
                                    idx = self.next_block_index
                                    self.next_block_index += 1
                                    self.open_text_index = idx
                                    events.append(
                                        (
                                            "content_block_start",
                                            {
                                                "type": "content_block_start",
                                                "index": idx,
                                                "content_block": {
                                                    "type": "text",
                                                    "text": "",
                                                },
                                            },
                                        )
                                    )
                                events.append(
                                    (
                                        "content_block_delta",
                                        {
                                            "type": "content_block_delta",
                                            "index": self.open_text_index,
                                            "delta": {
                                                "type": "text_delta",
                                                "text": text,
                                            },
                                        },
                                    )
                                )
                        if "functionCall" in part and isinstance(
                            part["functionCall"], dict
                        ):
                            self._close_open_text(events)
                            fc = part["functionCall"]
                            fn_name = fc.get("name")
                            if not isinstance(fn_name, str) or not fn_name.strip():
                                raise UpstreamStreamError(
                                    "Gemini functionCall part missing non-empty name"
                                )
                            fn_args = fc.get("args", {})
                            if fn_args is None:
                                fn_args = {}
                            if not isinstance(fn_args, dict):
                                raise UpstreamStreamError(
                                    "Gemini functionCall args must be a JSON object"
                                )
                            self.tool_call_seq += 1
                            raw_call_id = fc.get("id")
                            if isinstance(raw_call_id, str) and _SAFE_ID_RE.fullmatch(
                                raw_call_id
                            ):
                                tool_id = raw_call_id
                            else:
                                tool_id = f"toolu_{self.tool_call_seq:04d}"

                            idx = self.next_block_index
                            self.next_block_index += 1
                            self.saw_tool_use = True
                            args_json = json.dumps(
                                fn_args, separators=(",", ":"), ensure_ascii=False
                            )
                            events.append(
                                (
                                    "content_block_start",
                                    {
                                        "type": "content_block_start",
                                        "index": idx,
                                        "content_block": {
                                            "type": "tool_use",
                                            "id": tool_id,
                                            "name": fn_name,
                                            "input": {},
                                        },
                                    },
                                )
                            )
                            events.append(
                                (
                                    "content_block_delta",
                                    {
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": {
                                            "type": "input_json_delta",
                                            "partial_json": args_json,
                                        },
                                    },
                                )
                            )
                            events.append(
                                (
                                    "content_block_stop",
                                    {
                                        "type": "content_block_stop",
                                        "index": idx,
                                    },
                                )
                            )

                finish_reason = cand.get("finishReason")
                if isinstance(finish_reason, str) and finish_reason.strip():
                    self.finish_reason = finish_reason.strip()

        return events

    def finalize(self) -> list[tuple[str, dict[str, Any]]]:
        """Close any open block and emit `message_delta` + `message_stop`."""
        if self.finished:
            return []
        if not self.seen_any_chunk:
            raise UpstreamStreamError("Gemini SSE stream ended with no data events")

        events: list[tuple[str, dict[str, Any]]] = []
        self._ensure_started(events)
        self._close_open_text(events)

        stop_reason, stop_details = map_finish_reason(
            self.finish_reason,
            saw_tool_use=self.saw_tool_use,
            block_reason=self.block_reason,
            has_content=self.next_block_index > 0,
        )
        delta: dict[str, Any] = {
            "stop_reason": stop_reason,
            "stop_sequence": None,
        }
        if stop_details is not None:
            delta["stop_details"] = stop_details

        events.append(
            (
                "message_delta",
                {
                    "type": "message_delta",
                    "delta": delta,
                    "usage": self._current_usage(),
                },
            )
        )
        events.append(("message_stop", {"type": "message_stop"}))
        self.finished = True
        return events


def iter_sse_json_events(
    byte_lines: Iterable[bytes],
    *,
    max_event_bytes: int = MAX_SSE_EVENT_BYTES,
) -> Iterator[dict[str, Any]]:
    """Incrementally parse SSE byte lines into decoded JSON objects."""
    data_lines: list[str] = []
    buffered_bytes = 0

    def flush() -> dict[str, Any] | None:
        nonlocal buffered_bytes
        if not data_lines:
            return None
        raw_payload = "\n".join(data_lines).strip()
        data_lines.clear()
        buffered_bytes = 0
        if not raw_payload or raw_payload == "[DONE]":
            return None
        try:
            parsed = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            raise UpstreamStreamError(
                f"Gemini SSE event contained invalid JSON: {exc.msg}"
            ) from exc
        if not isinstance(parsed, dict):
            raise UpstreamStreamError("Gemini SSE JSON payload must be an object")
        return parsed

    for raw_line in byte_lines:
        if len(raw_line) > max_event_bytes:
            raise UpstreamStreamError("Gemini SSE line exceeded maximum allowed size")
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            event = flush()
            if event is not None:
                yield event
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if sep == "":
            continue
        if value.startswith(" "):
            value = value[1:]
        if field == "data":
            buffered_bytes += len(value.encode("utf-8"))
            if buffered_bytes > max_event_bytes:
                raise UpstreamStreamError("Gemini SSE event exceeded maximum allowed size")
            data_lines.append(value)

    trailing = flush()
    if trailing is not None:
        yield trailing


def _validate_api_key(raw: str | None) -> str:
    if raw is None:
        raise AuthConfigError(
            "fail-closed: provide --credential-connector <name> or set GEMINI_API_KEY"
        )
    trimmed = raw.strip()
    if not trimmed:
        raise AuthConfigError(
            "fail-closed: GEMINI_API_KEY is empty and --credential-connector was not provided"
        )
    if not all(0x21 <= ord(ch) <= 0x7E for ch in trimmed):
        raise AuthConfigError(
            "fail-closed: GEMINI_API_KEY contains illegal characters (value redacted)"
        )
    return trimmed


def load_dynamic_credentials_adder(
    module_path: str = DYNAMIC_CREDENTIALS_MODULE_PATH,
) -> Callable[..., Any]:
    """Dynamically import `add_surrogate_to_request` from Muse's dynamic_credentials helper."""
    if not os.path.isfile(module_path):
        raise AuthConfigError(
            f"fail-closed: dynamic credentials helper not found at {module_path}"
        )
    spec = importlib.util.spec_from_file_location(
        "muse_dynamic_credentials", module_path
    )
    if spec is None or spec.loader is None:
        raise AuthConfigError(
            f"fail-closed: unable to load module spec from {module_path}"
        )
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise AuthConfigError(
            f"fail-closed: failed to import dynamic credentials helper ({type(exc).__name__})"
        ) from exc
    adder = getattr(module, "add_surrogate_to_request", None)
    if not callable(adder):
        raise AuthConfigError(
            "fail-closed: dynamic credentials helper does not expose callable add_surrogate_to_request"
        )
    return adder


@dataclass(frozen=True)
class AuthStrategy:
    """Fail-closed outbound authentication strategy for Gemini x-goog-api-key."""

    mode: str  # "connector" or "env"
    connector_name: str | None = None
    surrogate_adder: Callable[..., Any] | None = None
    env_var_name: str = "GEMINI_API_KEY"

    @classmethod
    def from_config(
        cls,
        *,
        credential_connector: str | None = None,
        env: dict[str, str] | None = None,
        dynamic_credentials_path: str = DYNAMIC_CREDENTIALS_MODULE_PATH,
        surrogate_adder: Callable[..., Any] | None = None,
    ) -> "AuthStrategy":
        if credential_connector is not None:
            connector = credential_connector.strip()
            if not connector:
                raise AuthConfigError(
                    "fail-closed: --credential-connector must be a non-empty name"
                )
            adder = (
                surrogate_adder
                if surrogate_adder is not None
                else load_dynamic_credentials_adder(dynamic_credentials_path)
            )
            return cls(
                mode="connector",
                connector_name=connector,
                surrogate_adder=adder,
            )

        env_map = os.environ if env is None else env
        _validate_api_key(env_map.get("GEMINI_API_KEY"))
        return cls(mode="env")

    def apply(
        self,
        request: urllib.request.Request,
        *,
        env: dict[str, str] | None = None,
    ) -> list[str]:
        """Inject `x-goog-api-key` into `request` and return active secret values to scrub."""
        if self.mode == "connector":
            assert self.connector_name is not None and self.surrogate_adder is not None
            try:
                self.surrogate_adder(
                    request,
                    self.connector_name,
                    allowed_hosts=(GEMINI_HOST,),
                )
            except Exception as exc:
                raise AuthConfigError(
                    f"fail-closed: dynamic credential injection failed ({type(exc).__name__}): "
                    f"{sanitize_and_truncate(str(exc), max_chars=160)}"
                ) from exc

            injected_key = _get_header_case_insensitive(request, "x-goog-api-key")
            if not injected_key or not injected_key.strip():
                raise AuthConfigError(
                    "fail-closed: dynamic credential connector did not inject x-goog-api-key"
                )
            return [injected_key.strip()]

        env_map = os.environ if env is None else env
        api_key = _validate_api_key(env_map.get(self.env_var_name))
        request.add_header("x-goog-api-key", api_key)
        return [api_key]


def _get_header_case_insensitive(
    request: urllib.request.Request, name: str
) -> str | None:
    target = name.lower()
    for header_name, header_value in request.header_items():
        if header_name.lower() == target:
            return header_value
    return None


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP 3xx redirects to prevent credential leakage or host hopping."""

    def redirect_request(  # type: ignore[override]
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        raise RedirectRejectedError(code)

    def http_error_301(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        raise RedirectRejectedError(code)

    def http_error_302(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        raise RedirectRejectedError(code)

    def http_error_303(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        raise RedirectRejectedError(code)

    def http_error_307(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        raise RedirectRejectedError(code)

    def http_error_308(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        raise RedirectRejectedError(code)


def build_upstream_opener() -> urllib.request.OpenerDirector:
    """Create a hardened urllib opener with strict default TLS verification and zero redirects."""
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = True
    ssl_context.verify_mode = ssl.CERT_REQUIRED
    return urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl_context),
    )


class GeminiMessagesProxyServer(http.server.ThreadingHTTPServer):
    """Loopback-only HTTP server translating Anthropic Messages requests to Gemini SSE."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        port: int,
        auth_strategy: AuthStrategy,
        *,
        timeout: float = DEFAULT_UPSTREAM_TIMEOUT_SECS,
        upstream_opener: Callable[..., Any] | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.auth_strategy = auth_strategy
        self.upstream_timeout = timeout
        self._opener = upstream_opener or build_upstream_opener().open
        self.env = env
        # Hard-pin bind address to 127.0.0.1 (never public-bind).
        super().__init__((BIND_HOST, port), _GeminiMessagesRequestHandler)

    def open_upstream(self, request: urllib.request.Request) -> Any:
        return self._opener(request, timeout=self.upstream_timeout)


class _GeminiMessagesRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Silence default request logging so keys, headers, and payloads never hit stderr.
        return

    def _send_json_error(
        self,
        status: int,
        message: str,
        *,
        error_type: str | None = None,
        active_secrets: Iterable[str] = (),
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        envelope = build_anthropic_error_envelope(
            status,
            message,
            error_type=error_type,
            active_secrets=active_secrets,
        )
        body = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def _reject_method(self) -> None:
        self._send_json_error(
            405,
            "Only POST /v1/messages is accepted",
            error_type="invalid_request_error",
            extra_headers={"Allow": "POST"},
        )

    def do_GET(self) -> None:
        self._reject_method()

    def do_PUT(self) -> None:
        self._reject_method()

    def do_DELETE(self) -> None:
        self._reject_method()

    def do_PATCH(self) -> None:
        self._reject_method()

    def do_HEAD(self) -> None:
        self._reject_method()

    def do_OPTIONS(self) -> None:
        self._reject_method()

    def _collect_inbound_secrets(self) -> list[str]:
        secrets: list[str] = []
        for header_name in ("x-api-key", "authorization", "x-goog-api-key"):
            val = self.headers.get(header_name)
            if val and val.strip():
                secrets.append(val.strip())
                if val.lower().startswith("bearer "):
                    token = val[7:].strip()
                    if token:
                        secrets.append(token)
        return secrets

    def _read_bounded_body(self) -> bytes:
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding:
            raise ProxyError(
                411,
                "invalid_request_error",
                "Transfer-Encoding is not supported; send explicit Content-Length",
            )
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            raise ProxyError(
                411,
                "invalid_request_error",
                "Content-Length header is required",
            )
        try:
            content_length = int(raw_len.strip())
        except ValueError as exc:
            raise ProxyError(
                400,
                "invalid_request_error",
                "Content-Length must be a non-negative integer",
            ) from exc
        if content_length < 0:
            raise ProxyError(
                400,
                "invalid_request_error",
                "Content-Length must be a non-negative integer",
            )
        if content_length > MAX_REQUEST_BODY_BYTES:
            raise ProxyError(
                413,
                "invalid_request_error",
                f"Request body exceeds maximum size of {MAX_REQUEST_BODY_BYTES} bytes",
            )
        body = self.rfile.read(content_length)
        if len(body) > MAX_REQUEST_BODY_BYTES:
            raise ProxyError(
                413,
                "invalid_request_error",
                f"Request body exceeds maximum size of {MAX_REQUEST_BODY_BYTES} bytes",
            )
        return body

    def do_POST(self) -> None:
        assert isinstance(self.server, GeminiMessagesProxyServer)
        active_secrets = self._collect_inbound_secrets()

        if self.path != ALLOWED_PATH:
            self._send_json_error(
                404,
                "Only POST /v1/messages is accepted",
                error_type="not_found_error",
                active_secrets=active_secrets,
            )
            return

        try:
            raw_body = self._read_bounded_body()
            try:
                inbound_json = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise TranslationError("Request body must be valid UTF-8 JSON") from exc

            model, gemini_body = translate_anthropic_to_gemini(inbound_json)
            upstream_url = build_upstream_url(model)
            encoded_body = json.dumps(
                gemini_body, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")

            upstream_req = urllib.request.Request(
                upstream_url,
                data=encoded_body,
                method="POST",
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "Accept": "text/event-stream",
                },
            )
            # Inbound x-api-key is never forwarded; apply fail-closed Gemini auth instead.
            injected_secrets = self.server.auth_strategy.apply(
                upstream_req, env=self.server.env
            )
            active_secrets.extend(injected_secrets)
        except ProxyError as exc:
            self._send_json_error(
                exc.status,
                exc.message,
                error_type=exc.error_type,
                active_secrets=active_secrets,
            )
            return

        # Single upstream attempt only; strictly NO retry on 429 or any error.
        try:
            upstream_resp = self.server.open_upstream(upstream_req)
        except RedirectRejectedError as exc:
            self._send_json_error(
                exc.status,
                exc.message,
                error_type=exc.error_type,
                active_secrets=active_secrets,
            )
            return
        except urllib.error.HTTPError as exc:
            try:
                err_body = exc.read(MAX_UPSTREAM_ERROR_BODY_BYTES)
            except Exception:
                err_body = b""
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            if 300 <= exc.code < 400:
                self._send_json_error(
                    502,
                    f"Upstream HTTP redirect ({exc.code}) rejected",
                    error_type="api_error",
                    active_secrets=active_secrets,
                )
                return
            out_status, envelope = map_upstream_http_error(
                exc.code, err_body, active_secrets=active_secrets
            )
            self._send_json_error(
                out_status,
                envelope["error"]["message"],
                error_type=envelope["error"]["type"],
                active_secrets=active_secrets,
            )
            return
        except (TimeoutError, ssl.SSLError, urllib.error.URLError, OSError) as exc:
            is_timeout = isinstance(exc, TimeoutError) or (
                isinstance(exc, urllib.error.URLError)
                and isinstance(exc.reason, TimeoutError)
            )
            status = 504 if is_timeout else 502
            self._send_json_error(
                status,
                f"Gemini upstream transport failed ({type(exc).__name__}): {exc}",
                error_type="api_error",
                active_secrets=active_secrets,
            )
            return

        try:
            resp_status = getattr(upstream_resp, "status", 200)
            if 300 <= resp_status < 400:
                self._send_json_error(
                    502,
                    f"Upstream HTTP redirect ({resp_status}) rejected",
                    error_type="api_error",
                    active_secrets=active_secrets,
                )
                return
            if not (200 <= resp_status < 300):
                err_body = upstream_resp.read(MAX_UPSTREAM_ERROR_BODY_BYTES)
                out_status, envelope = map_upstream_http_error(
                    resp_status, err_body, active_secrets=active_secrets
                )
                self._send_json_error(
                    out_status,
                    envelope["error"]["message"],
                    error_type=envelope["error"]["type"],
                    active_secrets=active_secrets,
                )
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()

            translator = GeminiSseToAnthropicTranslator(model=model)
            try:
                for gemini_chunk in iter_sse_json_events(_iter_response_lines(upstream_resp)):
                    for event_type, event_payload in translator.feed_chunk(gemini_chunk):
                        self.wfile.write(
                            format_anthropic_sse_event(event_type, event_payload)
                        )
                    self.wfile.flush()

                for event_type, event_payload in translator.finalize():
                    self.wfile.write(
                        format_anthropic_sse_event(event_type, event_payload)
                    )
                self.wfile.flush()
            except (UpstreamStreamError, TimeoutError, OSError) as exc:
                err_status = exc.status if isinstance(exc, UpstreamStreamError) else 502
                err_type = (
                    exc.error_type if isinstance(exc, UpstreamStreamError) else "api_error"
                )
                err_envelope = build_anthropic_error_envelope(
                    err_status,
                    str(exc),
                    error_type=err_type,
                    active_secrets=active_secrets,
                )
                try:
                    self.wfile.write(format_anthropic_sse_event("error", err_envelope))
                    self.wfile.flush()
                except OSError:
                    pass
        finally:
            try:
                upstream_resp.close()
            except Exception:
                pass


def _iter_response_lines(response: Any) -> Iterator[bytes]:
    """Read lines incrementally from an HTTP response without buffering the entire stream."""
    while True:
        line = response.readline(MAX_SSE_EVENT_BYTES + 1)
        if not line:
            break
        yield line


def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Local 127.0.0.1 Anthropic Messages SSE <-> Gemini v1beta SSE smoke proxy."
        )
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Loopback TCP port to bind on 127.0.0.1 (0 picks an ephemeral port).",
    )
    parser.add_argument(
        "--credential-connector",
        default=None,
        help=(
            "Muse dynamic credential connector name injected via "
            "dynamic_credentials.add_surrogate_to_request as x-goog-api-key."
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_UPSTREAM_TIMEOUT_SECS,
        help="Upstream HTTPS timeout in seconds (1..=300).",
    )
    args = parser.parse_args(argv)
    if args.port < 0 or args.port > 65535:
        parser.error("--port must be between 0 and 65535")
    if (
        not math.isfinite(args.timeout)
        or args.timeout < MIN_UPSTREAM_TIMEOUT_SECS
        or args.timeout > MAX_UPSTREAM_TIMEOUT_SECS
    ):
        parser.error(
            f"--timeout must be between {MIN_UPSTREAM_TIMEOUT_SECS} and {MAX_UPSTREAM_TIMEOUT_SECS}"
        )
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)

    try:
        auth_strategy = AuthStrategy.from_config(
            credential_connector=args.credential_connector,
        )
    except AuthConfigError as exc:
        sys.stderr.write(f"[gemini-proxy] {exc.message}\n")
        sys.stderr.flush()
        return 2

    server = GeminiMessagesProxyServer(
        port=args.port,
        auth_strategy=auth_strategy,
        timeout=args.timeout,
    )

    def _handle_signal(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    actual_port = server.server_address[1]
    sys.stdout.write(f"READY {actual_port}\n")
    sys.stdout.flush()

    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
