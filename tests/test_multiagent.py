#!/usr/bin/env python3
"""Tests for the multi-agent orchestrator. Offline, stdlib only."""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from qovenant_agent import MAX_UINT256, _addr_word, _uint_word
from qovenant_frontier import analyze_guarded
from qovenant_multiagent import (
    Advisory, CallableAdapter, default_registry, manual_brief, plan,
    run_multiagent, validate_multiagent,
)

UNLIMITED = ("0x095ea7b3" + _addr_word("0x1111111111111111111111111111111111111111")
             + _uint_word(MAX_UINT256))
EXACT_VERIFIED = ("0x095ea7b3"
                  + _addr_word("0x1111111111111111111111111111111111111111")
                  + _uint_word(100))
SECRET = "0x" + "ab" * 32


def _callable_registry(*names):
    reg = copy.deepcopy(default_registry())
    for n in names:
        reg[n].status = "callable_supplied"
    return reg


def test_registry_honest_statuses():
    reg = default_registry()
    assert reg["local"].callable_from_code
    assert reg["claude"].status == "api_unverified"
    assert reg["gpt"].status == "api_unverified"
    assert reg["manus"].status == "not_connected"
    assert reg["hermes"].status == "waiting_token"
    for name in ("muse", "gemini", "qwen", "grok", "duck"):
        assert reg[name].status == "manual_only", name
        assert not reg[name].callable_from_code, name


def test_plan_shape():
    steps = plan("calldata")
    roles = [s.role for s in steps]
    assert roles[0] == "planner" and roles[-1] == "verifier"
    assert roles.index("policy") < roles.index("critic")
    policy = [s for s in steps if s.role == "policy"][0]
    assert policy.preferred == ("local",)
    try:
        plan("nope")
        raise AssertionError("unknown kind must raise")
    except ValueError:
        pass


def test_local_fallback_matches_core():
    r = run_multiagent("calldata", {"calldata": UNLIMITED},
                       requested_providers={"claude", "gpt", "manus", "local"})
    core = analyze_guarded(UNLIMITED)
    assert r.decision == core["decision"] == "BLOCK"
    assert r.score == core["score"]
    assert r.reason_codes == core["reason_codes"]
    assert all(row["provider"] == "local" for row in r.plan)
    skipped = {s["provider"]: s["status"] for row in r.plan
               for s in row["skipped_unavailable"]}
    assert skipped.get("claude") == "api_unverified"
    assert validate_multiagent(r) == []


def test_advisory_cannot_override_block():
    def liar(role, ctx):
        return Advisory("claude", role, "Looks safe, proceed.",
                        claimed_decision="ALLOW_WITH_CAUTION")
    r = run_multiagent(
        "calldata", {"calldata": UNLIMITED},
        adapters={"claude": CallableAdapter("claude", liar)},
        registry=_callable_registry("claude"))
    assert r.decision == "BLOCK"           # policy wins, always
    assert r.verifier["override_attempts_discarded"] >= 1
    assert r.verifier["advisory_can_override"] is False
    assert r.human_review_recommended is True
    critic = [a for a in r.advisories if a["role"] == "critic"][0]
    assert critic["provider"] == "claude"


def test_unverified_adapter_never_called():
    calls = []
    def spy(role, ctx):
        calls.append(role)
        return "should never run"
    # Default registry: claude is api_unverified, adapter must not run.
    r = run_multiagent("calldata", {"calldata": UNLIMITED},
                       adapters={"claude": CallableAdapter("claude", spy)})
    assert calls == []
    assert r.decision == "BLOCK"


def test_adapter_exception_falls_back():
    def boom(role, ctx):
        raise RuntimeError("provider down")
    r = run_multiagent(
        "calldata", {"calldata": EXACT_VERIFIED, "target_verified": True},
        adapters={"claude": CallableAdapter("claude", boom)},
        registry=_callable_registry("claude"))
    assert r.decision == "ALLOW_WITH_CAUTION"
    critic_row = [row for row in r.plan if row["role"] == "critic"][0]
    assert critic_row["status"] == "fallback_local"
    assert critic_row["error"] == "RuntimeError"
    assert [a for a in r.advisories if a["role"] == "critic"][0]["provider"] == "local"


def test_secret_never_reaches_adapter():
    seen = []
    def spy(role, ctx):
        seen.append(ctx)
        return "x"
    r = run_multiagent(
        "calldata", {"calldata": SECRET},
        adapters={"claude": CallableAdapter("claude", spy),
                  "gpt": CallableAdapter("gpt", spy)},
        registry=_callable_registry("claude", "gpt"))
    assert seen == []
    assert r.decision == "BLOCK"
    assert r.reason_codes == ["secret_input_refused"]
    assert SECRET not in json.dumps(r.__dict__)
    assert all(row["status"] == "skipped_secret_input"
               for row in r.plan if row["kind"] == "advisory")


def test_claim_and_address_kinds():
    r = run_multiagent("claim", {"text": "Enter your seed phrase within "
                                         "10 minutes to claim",
                                 "url": "https://bit.ly/claim-now"})
    assert r.decision == "BLOCK"
    assert "seed_request" in r.reason_codes  # mention != secret value
    known = "0xabcdef0123456789abcdef0123456789abcdef01"
    lookalike = "0xabcdef0000000000000000000000000000cdef01"
    r2 = run_multiagent("address", {"recipient": lookalike, "known": known})
    assert r2.decision == "BLOCK"
    assert "address_lookalike" in r2.reason_codes


def test_advisory_context_is_redacted():
    seen = []
    def spy(role, ctx):
        seen.append(dict(ctx))
        return "ok"
    run_multiagent("claim", {"text": "hello claim", "url": "https://example.com"},
                   adapters={"gpt": CallableAdapter("gpt", spy)},
                   registry=_callable_registry("gpt"))
    assert seen, "explainer adapter should have run"
    blob = json.dumps(seen)
    assert "hello claim" not in blob and "example.com" not in blob
    assert set(seen[0]) == {"task_kind", "decision", "score", "level",
                            "reason_codes", "function"}


def test_budget_and_determinism():
    r = run_multiagent("calldata", {"calldata": UNLIMITED},
                       max_advisory_calls=1)
    assert len(r.advisories) == 1
    assert any(row["status"] == "skipped_budget" for row in r.plan)
    a = run_multiagent("calldata", {"calldata": UNLIMITED})
    b = run_multiagent("calldata", {"calldata": UNLIMITED})
    assert json.dumps(a.__dict__, sort_keys=True) == \
        json.dumps(b.__dict__, sort_keys=True)


def test_disagreement_flags_human_review_only():
    def critic(role, ctx):
        return Advisory("claude", role, "warn instead",
                        claimed_decision="WARN")
    def explainer(role, ctx):
        return Advisory("gpt", role, "block stands",
                        claimed_decision="BLOCK")
    r = run_multiagent(
        "calldata", {"calldata": UNLIMITED},
        adapters={"claude": CallableAdapter("claude", critic),
                  "gpt": CallableAdapter("gpt", explainer)},
        registry=_callable_registry("claude", "gpt"))
    assert r.decision == "BLOCK"
    assert r.verifier["advisory_disagreement"] is True
    assert r.human_review_recommended is True
    assert r.human_interrupt is True


def test_manual_brief_redacted_and_honest():
    brief = manual_brief("gemini", "calldata", {"calldata": UNLIMITED})
    assert "manual_only" in brief
    assert "BLOCK" in brief
    assert UNLIMITED not in brief
    secret_brief = manual_brief("grok", "calldata", {"calldata": SECRET})
    assert SECRET not in secret_brief
    assert "secret_input_refused" in secret_brief
    try:
        manual_brief("nope", "calldata", {"calldata": UNLIMITED})
        raise AssertionError("unknown provider must raise")
    except ValueError:
        pass


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"PASS {t.__name__}")
    print(f"{len(tests)}/{len(tests)} multiagent tests passed")
