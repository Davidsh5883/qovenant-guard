#!/usr/bin/env python3
"""Qovenant Guard — MCP server (stdio, read-only, offline).

Exposes the deterministic Qovenant checks as MCP tools over
newline-delimited JSON-RPC 2.0 on stdin/stdout, using only the Python
standard library. No network, wallet, signing, transfer, approval, or
secret handling: secret-shaped input is refused with BLOCK and is never
echoed back (error messages name fields, never values).

Tools:
- qovenant_check_calldata  -> qovenant_frontier.analyze_guarded
- qovenant_check_claim     -> qovenant_guard.run (text/url shape only,
                              the URL is never fetched)
- qovenant_check_address   -> qovenant_guard.run (look-alike check)
- qovenant_benchmark       -> qovenant_agent.run_benchmark
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from qovenant_agent import run_benchmark
from qovenant_frontier import analyze_guarded, secret_tripwire
from qovenant_guard import run as guard_run

FALLBACK_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = {
    "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25",
}
SERVER_INFO = {"name": "qovenant-guard", "version": "0.1.0"}
INSTRUCTIONS = (
    "Read-only, offline wallet-safety checks. Never paste a seed phrase "
    "or private key: Qovenant never needs secrets and cannot connect a "
    "wallet, sign, send, or approve anything. A BLOCK or WARN verdict "
    "pauses for a human decision; nothing is executed."
)

_MAX_CALLDATA = 200_000
_MAX_TEXT = 50_000
_MAX_URL = 8_000
_MAX_ADDRESS = 256


class InvalidParams(Exception):
    """JSON-RPC -32602. Messages name fields only, never values."""


_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS = [
    {
        "name": "qovenant_check_calldata",
        "title": "Check calldata before signing",
        "description": (
            "Decode EVM calldata locally and return a deterministic "
            "ALLOW_WITH_CAUTION / WARN / BLOCK verdict (unlimited "
            "approvals, approval-for-all, malformed or unknown calls). "
            "Secret-shaped input is refused with BLOCK and never echoed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "calldata": {
                    "type": "string",
                    "description": "Hex calldata (0x-prefixed) to inspect. "
                                   "Never a seed phrase or private key.",
                },
                "target_verified": {
                    "type": "boolean",
                    "default": False,
                    "description": "True only if the spender/operator "
                                   "contract is verified and known.",
                },
                "known": {
                    "type": "string",
                    "description": "Optional known-good recipient address "
                                   "for look-alike (poisoning) comparison.",
                },
                "lang": {
                    "type": "string",
                    "enum": ["en", "id"],
                    "default": "en",
                },
            },
            "required": ["calldata"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object"},
        "annotations": dict(_ANNOTATIONS),
    },
    {
        "name": "qovenant_check_claim",
        "title": "Check a claim text or link",
        "description": (
            "Inspect claim/airdrop text and/or a URL's shape for scam "
            "signals (seed requests, deposit-to-claim, urgency, bait "
            "domains). The URL is never fetched. At least one of text "
            "or url is required. Input is never echoed back."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string",
                         "description": "Claim/announcement text."},
                "url": {"type": "string",
                        "description": "Claim link (shape only)."},
            },
            "required": [],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object"},
        "annotations": dict(_ANNOTATIONS),
    },
    {
        "name": "qovenant_check_address",
        "title": "Check a recipient address",
        "description": (
            "Check whether a recipient address only look-alike-matches "
            "a known-good address (address-poisoning shape). Addresses "
            "are never echoed back."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipient": {"type": "string",
                              "description": "Address about to be paid."},
                "known": {"type": "string",
                          "description": "Known-good address to "
                                         "compare against."},
            },
            "required": ["recipient"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object"},
        "annotations": dict(_ANNOTATIONS),
    },
    {
        "name": "qovenant_benchmark",
        "title": "Run the local benchmark",
        "description": (
            "Run the built-in deterministic benchmark cases and report "
            "pass/total. Takes no arguments."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object"},
        "annotations": dict(_ANNOTATIONS),
    },
]


# --- strict argument validation (values are never put in messages) ---

def _check_keys(arguments: dict, allowed: set, required: set) -> None:
    if set(arguments) - allowed:
        raise InvalidParams("unknown argument")
    if required - set(arguments):
        raise InvalidParams(
            "missing required argument: "
            + ", ".join(sorted(required - set(arguments))))


def _str_arg(arguments, name, max_len, *, allow_empty=False):
    """Return the string, or None if absent/empty-optional."""
    if name not in arguments:
        return None
    value = arguments[name]
    if not isinstance(value, str):
        raise InvalidParams(f"argument {name} must be a string")
    if len(value) > max_len:
        raise InvalidParams(f"argument {name} is too long")
    if not value.strip() and not allow_empty:
        return None
    return value


def _secret_block() -> dict:
    return {
        "decision": "BLOCK",
        "policy": "BLOCK",
        "score": 95,
        "level": "critical",
        "findings": [{
            "code": "secret_input_refused",
            "severity": "critical",
            "points": 95,
            "message": "Secret-shaped input refused. Never paste a "
                       "seed phrase or private key anywhere.",
        }],
        "safe_next_step": "Do not sign or send. Qovenant never needs "
                          "a seed phrase or private key.",
    }


def _verdict_dict(verdict) -> dict:
    # guard verdicts name the outcome "policy"; mirror it as "decision"
    # so all tools share one field name. Input is never included.
    return {"decision": verdict.policy, **asdict(verdict)}


def _check_calldata(arguments: dict) -> dict:
    _check_keys(arguments,
                {"calldata", "target_verified", "known", "lang"},
                {"calldata"})
    calldata = _str_arg(arguments, "calldata", _MAX_CALLDATA,
                        allow_empty=True)
    target_verified = arguments.get("target_verified", False)
    if type(target_verified) is not bool:
        raise InvalidParams("argument target_verified must be a boolean")
    known = _str_arg(arguments, "known", _MAX_ADDRESS)
    lang = arguments.get("lang", "en")
    if lang not in ("en", "id"):
        raise InvalidParams("argument lang must be 'en' or 'id'")
    if known and secret_tripwire(known):
        # Same redacted BLOCK shape as a secret calldata; the value
        # itself is only hashed inside analyze_guarded, never echoed.
        return analyze_guarded(known)
    return analyze_guarded(calldata, target_verified=target_verified,
                           known=known, lang=lang)


def _check_claim(arguments: dict) -> dict:
    _check_keys(arguments, {"text", "url"}, set())
    text = _str_arg(arguments, "text", _MAX_TEXT)
    url = _str_arg(arguments, "url", _MAX_URL)
    if text is None and url is None:
        raise InvalidParams("at least one of text or url is required")
    verdict = guard_run(text=text or "", url=url or "")
    if verdict.policy != "BLOCK":
        # A bare mnemonic/private key pasted as text or url is not a
        # "seed request" the guard patterns catch; refuse it too.
        # (Phrase mentions already BLOCK above as seed_request.)
        for value in (text, url):
            if value and secret_tripwire(value):
                return _secret_block()
    return _verdict_dict(verdict)


def _check_address(arguments: dict) -> dict:
    _check_keys(arguments, {"recipient", "known"}, {"recipient"})
    recipient = _str_arg(arguments, "recipient", _MAX_ADDRESS)
    if recipient is None:
        raise InvalidParams("argument recipient must not be empty")
    known = _str_arg(arguments, "known", _MAX_ADDRESS)
    if secret_tripwire(recipient) or (known and secret_tripwire(known)):
        return _secret_block()
    return _verdict_dict(guard_run(recipient=recipient, known=known))


def _benchmark(arguments: dict) -> dict:
    _check_keys(arguments, set(), set())
    return run_benchmark()


_HANDLERS = {
    "qovenant_check_calldata": _check_calldata,
    "qovenant_check_claim": _check_claim,
    "qovenant_check_address": _check_address,
    "qovenant_benchmark": _benchmark,
}


# --- JSON-RPC 2.0 dispatch ---

def _result(request_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": code, "message": message}}


def _params_dict(params, allowed_keys: set) -> dict:
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise InvalidParams("params must be an object")
    if set(params) - allowed_keys:
        raise InvalidParams("unknown params field")
    return params


def _initialize(params) -> dict:
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise InvalidParams("params must be an object")
    version = params.get("protocolVersion")
    if version is not None and not isinstance(version, str):
        raise InvalidParams("protocolVersion must be a string")
    for field in ("capabilities", "clientInfo"):
        if field in params and not isinstance(params[field], dict):
            raise InvalidParams(f"{field} must be an object")
    negotiated = (version if version in SUPPORTED_PROTOCOL_VERSIONS
                  else FALLBACK_PROTOCOL_VERSION)
    return {
        "protocolVersion": negotiated,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": dict(SERVER_INFO),
        "instructions": INSTRUCTIONS,
    }


def _tools_call(params) -> dict:
    params = _params_dict(params, {"name", "arguments", "_meta"})
    name = params.get("name")
    if not isinstance(name, str) or not name:
        raise InvalidParams("params.name must be a non-empty string")
    arguments = params.get("arguments", {})
    if not isinstance(arguments, dict):
        raise InvalidParams("params.arguments must be an object")
    handler = _HANDLERS.get(name)
    if handler is None:
        raise InvalidParams("unknown tool")
    payload = handler(arguments)
    return {
        "content": [{
            "type": "text",
            "text": json.dumps(payload, ensure_ascii=False,
                               sort_keys=True),
        }],
        "structuredContent": payload,
        "isError": False,
    }


def handle_message(message) -> dict | None:
    """One parsed JSON-RPC message -> response dict, or None when the
    message is a notification (notifications never get a response)."""
    if not isinstance(message, dict):
        return _error(None, -32600, "invalid request")
    is_notification = "id" not in message
    request_id = message.get("id")
    method = message.get("method")
    if (message.get("jsonrpc", "2.0") != "2.0"
            or not isinstance(method, str)):
        return None if is_notification else _error(
            request_id, -32600, "invalid request")
    params = message.get("params", {})
    try:
        if method == "initialize":
            return _result(request_id, _initialize(params))
        if method == "notifications/initialized":
            return None
        if method == "ping":
            _params_dict(params, {"_meta"})
            return _result(request_id, {})
        if method == "tools/list":
            params = _params_dict(params, {"cursor", "_meta"})
            cursor = params.get("cursor")
            if cursor is not None and not isinstance(cursor, str):
                raise InvalidParams("cursor must be a string")
            return _result(request_id, {"tools": TOOLS})
        if method == "tools/call":
            return _result(request_id, _tools_call(params))
        if is_notification:
            return None
        return _error(request_id, -32601, "method not found")
    except InvalidParams as exc:
        if is_notification:
            return None
        return _error(request_id, -32602, str(exc))
    except Exception:
        # Never leak exception text: it could contain input values.
        if is_notification:
            return None
        return _error(request_id, -32603, "internal error")


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                response = _error(None, -32700, "parse error")
            else:
                response = handle_message(message)
            if response is not None:
                sys.stdout.write(
                    json.dumps(response, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
