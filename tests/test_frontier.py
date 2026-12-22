#!/usr/bin/env python3
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from qovenant_agent import MAX_UINT256
from qovenant_frontier import (analyze_guarded, eval_pass_k,
                               resume_checkpoint, validate_structured)

def word_addr(a): return a[2:].rjust(64, "0")
def word_uint(v): return f"{v:064x}"

UNLIMITED = ("0x095ea7b3" + word_addr("0x1111111111111111111111111111111111111111")
             + word_uint(MAX_UINT256))
EXACT = ("0x095ea7b3" + word_addr("0x1111111111111111111111111111111111111111")
         + word_uint(100))

def test_unlimited_blocks_with_interrupt():
    r = analyze_guarded(UNLIMITED)
    assert r["decision"] == "BLOCK" and r["human_interrupt"]
    assert r["checkpoint"]["status"] == "awaiting_human"
    assert "unlimited_unverified_spender" in r["reason_codes"]
    assert validate_structured(r) == []

def test_exact_verified_completes_without_interrupt():
    r = analyze_guarded(EXACT, target_verified=True)
    assert r["decision"] == "ALLOW_WITH_CAUTION" and not r["human_interrupt"]
    assert r["checkpoint"]["status"] == "completed"

def test_secret_input_refused_and_never_echoed():
    fake_key = "0x" + "ab" * 32
    r = analyze_guarded(fake_key)
    assert r["decision"] == "BLOCK"
    assert r["reason_codes"] == ["secret_input_refused"]
    assert fake_key not in json.dumps(r)
    fake_phrase = " ".join(["abandon"] * 11 + ["about"])
    r2 = analyze_guarded(fake_phrase)
    assert r2["reason_codes"] == ["secret_input_refused"]
    assert "abandon" not in json.dumps(r2)

def test_trace_is_redacted_no_calldata_no_address():
    r = analyze_guarded(UNLIMITED)
    dumped = json.dumps(r)
    assert UNLIMITED not in dumped
    assert "1111111111111111111111111111111111111111" not in dumped
    assert r["trace"]["redacted"] and len(r["trace"]["input_sha256"]) == 64

def test_checkpoint_id_is_idempotent():
    a, b = analyze_guarded(UNLIMITED), analyze_guarded(UNLIMITED)
    assert a["checkpoint"]["id"] == b["checkpoint"]["id"]

def test_resume_records_human_decision_executes_nothing():
    r = analyze_guarded(UNLIMITED)
    closed = resume_checkpoint(r, "acknowledged_do_not_sign")
    assert closed["checkpoint"]["status"] == "closed_by_human"
    assert closed["checkpoint"]["executed"] is False
    assert r["checkpoint"]["status"] == "awaiting_human"  # original untouched
    assert not any(closed["capabilities"].values())

def test_resume_rejects_unknown_decision_and_completed():
    r = analyze_guarded(UNLIMITED)
    try:
        resume_checkpoint(r, "sign_it_for_me")
        raise AssertionError("should have raised")
    except ValueError:
        pass
    done = analyze_guarded(EXACT, target_verified=True)
    try:
        resume_checkpoint(done, "acknowledged_do_not_sign")
        raise AssertionError("should have raised")
    except ValueError:
        pass

def test_output_guardrail_catches_escalation():
    r = analyze_guarded(EXACT, target_verified=True)
    r["capabilities"]["sign"] = True
    assert "capability_escalation" in validate_structured(r)

def test_eval_pass_k_stable():
    e = eval_pass_k(3)
    assert e["pass_k"] and e["stable"] and e["passed"] == e["total"] == 6

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t(); print("PASS", t.__name__)
    print(f"All {len(tests)} frontier tests passed.")
