#!/usr/bin/env python3
"""Real subprocess stdio tests for qovenant_mcp.py (NDJSON JSON-RPC)."""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "qovenant_mcp.py")

UNLIMITED = ("0x095ea7b3" + "0" * 24 + "11" * 20 + "f" * 64)
SECRET = "0x" + "ab" * 32
CLAIM_MARKER = "MARKERXYZ123"
CLAIM_TEXT = f"Enter your seed phrase to claim {CLAIM_MARKER}"


def req(request_id, method, params=None):
    msg = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def run_server(messages):
    """Feed messages (dicts, or raw strings) to a real server process
    over stdio; return (responses, raw_stdout)."""
    lines = [m if isinstance(m, str) else json.dumps(m) for m in messages]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.run(
        [sys.executable, SERVER],
        input="\n".join(lines) + "\n",
        capture_output=True, text=True, timeout=15,
        cwd=tempfile.gettempdir(), env=env)
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == "", proc.stderr
    responses = [json.loads(line) for line in proc.stdout.splitlines()
                 if line.strip()]
    return responses, proc.stdout


def by_id(responses):
    return {r["id"]: r for r in responses}


def call(request_id, name, arguments):
    return req(request_id, "tools/call",
               {"name": name, "arguments": arguments})


def structured(response):
    result = response["result"]
    assert result["isError"] is False
    payload = result["structuredContent"]
    assert isinstance(payload, dict)
    # content text is the same payload as JSON
    assert json.loads(result["content"][0]["text"]) == payload
    assert result["content"][0]["type"] == "text"
    return payload


def test_initialize_negotiates_ping_and_notification_is_silent():
    responses, _ = run_server([
        req(1, "initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "0"},
        }),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        req(2, "ping"),
    ])
    assert [r["id"] for r in responses] == [1, 2]  # no reply to notif.
    init = responses[0]["result"]
    assert init["protocolVersion"] == "2025-03-26"
    assert init["serverInfo"]["name"] == "qovenant-guard"
    assert "tools" in init["capabilities"]
    assert responses[1]["result"] == {}


def test_initialize_fallback_protocol_version():
    responses, _ = run_server([
        req(1, "initialize", {"capabilities": {}}),
        req(2, "initialize", {"protocolVersion": "2099-01-01"}),
    ])
    got = by_id(responses)
    assert got[1]["result"]["protocolVersion"] == "2024-11-05"
    assert got[2]["result"]["protocolVersion"] == "2024-11-05"


def test_tools_list_four_readonly_tools():
    responses, _ = run_server([req(1, "tools/list")])
    tools = responses[0]["result"]["tools"]
    assert [t["name"] for t in tools] == [
        "qovenant_check_calldata", "qovenant_check_claim",
        "qovenant_check_address", "qovenant_benchmark"]
    for tool in tools:
        ann = tool["annotations"]
        assert ann["readOnlyHint"] is True
        assert ann["destructiveHint"] is False
        assert ann["openWorldHint"] is False
        assert tool["inputSchema"]["additionalProperties"] is False
    assert tools[0]["inputSchema"]["required"] == ["calldata"]
    assert tools[2]["inputSchema"]["required"] == ["recipient"]


def test_calldata_unlimited_blocks():
    responses, raw = run_server([
        call(1, "qovenant_check_calldata", {"calldata": UNLIMITED})])
    payload = structured(responses[0])
    assert payload["decision"] == "BLOCK"
    assert "unlimited_unverified_spender" in payload["reason_codes"]
    assert payload["human_interrupt"] is True
    assert UNLIMITED not in raw
    assert "11" * 20 not in raw  # spender address redacted too


def test_secret_calldata_blocks_without_echo():
    responses, raw = run_server([
        call(1, "qovenant_check_calldata", {"calldata": SECRET})])
    payload = structured(responses[0])
    assert payload["decision"] == "BLOCK"
    assert payload["reason_codes"] == ["secret_input_refused"]
    assert SECRET not in raw
    assert SECRET[2:] not in raw


def test_claim_seed_request_blocks_without_echo():
    responses, raw = run_server([
        call(1, "qovenant_check_claim", {"text": CLAIM_TEXT})])
    payload = structured(responses[0])
    assert payload["decision"] == "BLOCK"
    assert payload["policy"] == "BLOCK"
    assert "seed_request" in [f["code"] for f in payload["findings"]]
    assert CLAIM_MARKER not in raw
    assert CLAIM_TEXT not in raw


def test_unknown_method_error():
    responses, _ = run_server([req(7, "wallet/sign", {})])
    assert responses[0]["id"] == 7
    assert responses[0]["error"]["code"] == -32601
    assert "result" not in responses[0]


def test_invalid_params_errors():
    responses, raw = run_server([
        call(1, "qovenant_check_calldata",
             {"calldata": UNLIMITED, "surprise": True}),
        call(2, "qovenant_check_calldata",
             {"calldata": UNLIMITED, "target_verified": "yes"}),
        call(3, "qovenant_check_calldata", {}),
        call(4, "qovenant_check_calldata",
             {"calldata": UNLIMITED, "lang": "fr"}),
        call(5, "qovenant_check_claim", {}),
        call(6, "qovenant_nope", {}),
        call(7, "qovenant_benchmark", {"extra": 1}),
    ])
    got = by_id(responses)
    for request_id in range(1, 8):
        assert got[request_id]["error"]["code"] == -32602, got[request_id]
    assert UNLIMITED not in raw


def test_address_lookalike_and_benchmark():
    responses, _ = run_server([
        call(1, "qovenant_check_address", {
            "recipient": "0xabcdef0000000000000000000000000000cdef01",
            "known": "0xabcdef0123456789abcdef0123456789abcdef01",
        }),
        call(2, "qovenant_benchmark", {}),
    ])
    got = by_id(responses)
    payload = structured(got[1])
    assert payload["decision"] == "BLOCK"
    assert "address_lookalike" in [f["code"] for f in payload["findings"]]
    bench = structured(got[2])
    assert bench["passed"] == bench["total"] == 6
    assert len(bench["rows"]) == 6


def test_parse_error_without_echo():
    responses, raw = run_server([f"not json {CLAIM_MARKER}"])
    assert responses[0]["id"] is None
    assert responses[0]["error"]["code"] == -32700
    assert CLAIM_MARKER not in raw


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for t in tests:
        t()
        print("PASS", t.__name__)
    print(f"All {len(tests)} MCP tests passed.")
