#!/usr/bin/env python3
"""Qovenant Guard — Fase 0 frontier slice (local, read-only, offline).

Implements, in code, the first safe patterns from
~/workspace/dewan-ai/TEKNOLOGI-FRONTIER-UNTUK-QOVENANT.md:

- #3 Guardrail tripwire: secret-shaped input is refused before processing
  and is never echoed back (hash-only trace).
- #7 Structured output: one stable verdict contract (verdict.schema.json),
  validated in code; a mismatch with the deterministic policy is dropped.
- #6 Checkpoint + interrupt: WARN/BLOCK pauses for a human decision.
  Resuming only records the human's acknowledgement; it executes nothing.
- #11 Redacted trace: input SHA-256 + verdict + reason codes only.
  No calldata, no addresses, no secrets in the trace.
- #12 Eval Pass^k: the benchmark must pass identically k times in a row.
- #17 Idempotency: the same input + options always yield the same
  checkpoint id, so a repeated check never creates a second action.

The deterministic policy in qovenant_agent/qovenant_guard remains the
only decider. No wallet, signing, transfer, approval, network, or
secrets. An LLM may explain this output later; it cannot change it.
"""
from __future__ import annotations

import hashlib
import json
import re

from qovenant_agent import analyze, run_benchmark

SCHEMA_VERSION = "qovenant.verdict/1"
DECISIONS = {"ALLOW_WITH_CAUTION", "WARN", "BLOCK"}
HUMAN_DECISIONS = {"acknowledged_do_not_sign", "acknowledged_proceed_manually"}

_PRIVATE_KEY_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_WORD_RE = re.compile(r"^[a-z]{3,8}$")
_SECRET_PHRASES = ("seed phrase", "recovery phrase", "mnemonic",
                   "private key", "frasa pemulihan")


def _input_hash(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def secret_tripwire(text: str) -> str | None:
    """Return a reason code if the input looks like a secret, else None.

    The input itself is never returned, logged, or stored by callers.
    """
    stripped = text.strip()
    if _PRIVATE_KEY_RE.match(stripped):
        return "secret_input_refused"
    words = stripped.lower().split()
    if len(words) in (12, 15, 18, 21, 24) and all(_WORD_RE.match(w) for w in words):
        return "secret_input_refused"
    lowered = stripped.lower()
    if any(phrase in lowered for phrase in _SECRET_PHRASES):
        return "secret_input_refused"
    return None


def _structured(*, decision, score, level, reason_codes, function,
                selector, input_hash, safe_next_step) -> dict:
    interrupt = decision in ("WARN", "BLOCK")
    return {
        "schema_version": SCHEMA_VERSION,
        "decision": decision,
        "score": score,
        "level": level,
        "reason_codes": list(reason_codes),
        "decoded": {"function": function, "selector": selector},
        "human_interrupt": interrupt,
        "checkpoint": {
            # Idempotent: same input + verdict -> same id, every time.
            "id": hashlib.sha256(
                f"{input_hash}:{decision}".encode("utf-8")).hexdigest()[:16],
            "status": "awaiting_human" if interrupt else "completed",
            "human_decision": None,
            "executed": False,
        },
        "capabilities": {"wallet": False, "sign": False, "transfer": False,
                         "approve": False, "network": False, "secrets": False},
        "trace": {"input_sha256": input_hash, "redacted": True},
        "safe_next_step": safe_next_step,
    }


def validate_structured(result: dict) -> list[str]:
    """Output guardrail: return schema/policy violations (empty = valid)."""
    problems = []
    if result.get("schema_version") != SCHEMA_VERSION:
        problems.append("bad_schema_version")
    if result.get("decision") not in DECISIONS:
        problems.append("bad_decision")
    if not isinstance(result.get("score"), int) or not 0 <= result["score"] <= 100:
        problems.append("bad_score")
    if not result.get("reason_codes"):
        problems.append("missing_reason_codes")
    if any(result.get("capabilities", {}).values()):
        problems.append("capability_escalation")
    if result.get("checkpoint", {}).get("executed"):
        problems.append("executed_must_be_false")
    if result.get("decision") in ("WARN", "BLOCK") and not result.get("human_interrupt"):
        problems.append("missing_human_interrupt")
    if not result.get("trace", {}).get("redacted"):
        problems.append("trace_not_redacted")
    return problems


def analyze_guarded(calldata: str, *, target_verified=False,
                    known=None, lang="en") -> dict:
    """Guardrailed, structured, checkpointed verdict for one calldata."""
    input_hash = _input_hash(calldata)
    if secret_tripwire(calldata):
        result = _structured(
            decision="BLOCK", score=95, level="critical",
            reason_codes=["secret_input_refused"],
            function="refused", selector="", input_hash=input_hash,
            safe_next_step="Do not paste a seed phrase or private key "
                           "anywhere. Qovenant never needs it.")
    else:
        core = analyze(calldata, target_verified=target_verified,
                       known=known, lang=lang)
        result = _structured(
            decision=core.decision, score=core.score, level=core.level,
            reason_codes=[f["code"] for f in core.findings],
            function=core.decoded["function"],
            selector=core.decoded["selector"],
            input_hash=input_hash, safe_next_step=core.safe_next_step)
    problems = validate_structured(result)
    if problems:  # fail closed: never hand out an invalid verdict
        raise ValueError(f"structured verdict invalid: {problems}")
    return result


def resume_checkpoint(result: dict, human_decision: str) -> dict:
    """Record the human's decision on an interrupted checkpoint.

    This never signs, sends, approves, or calls anything. It only
    closes the checkpoint with what the human chose to do themselves.
    """
    if human_decision not in HUMAN_DECISIONS:
        raise ValueError(f"unknown human decision: {human_decision}")
    checkpoint = result["checkpoint"]
    if checkpoint["status"] != "awaiting_human":
        raise ValueError("checkpoint is not awaiting a human decision")
    resumed = json.loads(json.dumps(result))  # deep copy, original untouched
    resumed["checkpoint"]["status"] = "closed_by_human"
    resumed["checkpoint"]["human_decision"] = human_decision
    resumed["checkpoint"]["executed"] = False
    problems = validate_structured(resumed)
    if problems:
        raise ValueError(f"structured verdict invalid: {problems}")
    return resumed


def eval_pass_k(k: int = 3) -> dict:
    """Pass^k: the whole benchmark must pass identically k times."""
    runs = [run_benchmark() for _ in range(k)]
    signatures = [json.dumps(r["rows"], sort_keys=True) for r in runs]
    return {
        "k": k,
        "passed": runs[0]["passed"],
        "total": runs[0]["total"],
        "stable": len(set(signatures)) == 1,
        "pass_k": all(r["passed"] == r["total"] for r in runs)
                  and len(set(signatures)) == 1,
    }


if __name__ == "__main__":
    print(json.dumps(eval_pass_k(), indent=2))
