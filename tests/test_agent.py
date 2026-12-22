#!/usr/bin/env python3
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from qovenant_agent import analyze, decode_calldata, run_benchmark, MAX_UINT256

def word_addr(a): return a[2:].rjust(64, "0")
def word_uint(v): return f"{v:064x}"

def test_decode_approve():
    d = decode_calldata("0x095ea7b3" + word_addr("0x1111111111111111111111111111111111111111") + word_uint(100))
    assert d.function == "approve" and d.args["amount"] == 100

def test_unlimited_unverified_blocks():
    data = "0x095ea7b3" + word_addr("0x1111111111111111111111111111111111111111") + word_uint(MAX_UINT256)
    assert analyze(data).decision == "BLOCK"

def test_exact_verified_allows_with_caution():
    data = "0x095ea7b3" + word_addr("0x1111111111111111111111111111111111111111") + word_uint(100)
    assert analyze(data, target_verified=True).decision == "ALLOW_WITH_CAUTION"

def test_unknown_warns_and_malformed_blocks():
    assert analyze("0xdeadbeef" + word_uint(1)).decision == "WARN"
    assert analyze("0x095ea7b3").decision == "BLOCK"
    assert analyze("not-hex").decision == "BLOCK"

def test_capabilities_are_read_only():
    r = analyze("0xdeadbeef" + word_uint(1), lang="id")
    assert not any(r.capabilities.values())
    assert "tidak menandatangani" in r.explanation

def test_benchmark():
    b = run_benchmark()
    assert b["passed"] == b["total"] == 6

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t(); print("PASS", t.__name__)
    print(f"All {len(tests)} agent tests passed.")
