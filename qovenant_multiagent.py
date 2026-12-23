#!/usr/bin/env python3
"""Qovenant Guard — multi-agent orchestrator (local, read-only, offline).

Honest scope
------------
This module does NOT merge Muse, Claude, Gemini, GPT, Manus, Qwen, or
Grok into one model, and it does not claim any external API works.
What it builds is the architecture that can *use* their different
strengths safely when (and only when) access is verified:

    planner -> scanner/researcher -> deterministic policy (decider)
            -> critic -> explainer -> verifier -> human checkpoint

Roles borrow the *strength profile* each system is known for
(coordination, deep critique, large-context research, coding,
deliverable execution, realtime/social signal), but a role is only
filled by a provider that is actually callable. Everything else
falls back to the local deterministic core, which always works
offline and is the only component allowed to decide
ALLOW_WITH_CAUTION / WARN / BLOCK.

Provider status (22 Dec 2026, stated plainly):
- local: verified, deterministic, always available (fallback).
- Muse (coordinator), Gemini, Grok, Qwen, Duck.ai, ChatGPT guest:
  reachable manually through the owner's sessions — ``manual_only``.
  The orchestrator can emit a redacted brief packet for them; it
  cannot call them from code.
- Claude API, GPT API: keys were entered but test calls failed
  (401) — ``api_unverified``. Never routed to.
- Hermes: waiting for the owner's bot/token — ``waiting_token``.
- Manus: not connected — ``not_connected``.

A future verified integration is plugged in by supplying a callable
adapter in code (``CallableAdapter``); until then no network call is
made, no key is read, and no provider is claimed as connected.

Safety contract (unchanged from the core):
- Secret-shaped input is refused before any adapter sees it.
- Advisory (LLM) output is data: it can add a human-review flag,
  it can never change decision, score, or reason codes. An advisory
  that tries to override is flagged and its override discarded.
- No wallet, signing, transfer, approval execution, or secrets.
- Trace is hash-only and redacted; identical input -> identical
  output (idempotent, no timestamps in the verdict body).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from typing import Callable, Optional

from qovenant_frontier import analyze_guarded, secret_tripwire
from qovenant_guard import run as guard_run

SCHEMA_VERSION = "qovenant.multiagent/1"
DECISIONS = {"ALLOW_WITH_CAUTION", "WARN", "BLOCK"}
TASK_KINDS = {"calldata", "claim", "address"}

# Status values that may be routed to from code. Everything else is
# documentation/manual only and must fall back to local.
CALLABLE_STATUSES = {"local_verified", "callable_supplied"}


# --------------------------------------------------------------------------
# Provider registry — honest status, no unverified API claimed as working
# --------------------------------------------------------------------------

@dataclass
class Provider:
    name: str
    strengths: tuple          # role names this provider is suited for
    status: str               # see module docstring
    note: str = ""

    @property
    def callable_from_code(self) -> bool:
        return self.status in CALLABLE_STATUSES


def default_registry() -> dict:
    """Provider -> honest access status. No keys, no network, no claims."""
    rows = [
        Provider("local", ("planner", "scanner", "policy", "critic",
                           "explainer", "verifier"),
                 "local_verified",
                 "Deterministic core; always available; sole decider."),
        Provider("muse", ("planner", "coordinator", "verifier"),
                 "manual_only",
                 "Coordinator in the owner's sessions; not callable here."),
        Provider("claude", ("critic", "deep_reasoner"),
                 "api_unverified",
                 "API key entered, test call failed 401; do not route."),
        Provider("gemini", ("researcher", "scanner"),
                 "manual_only",
                 "Google AI Studio session; large-context/multimodal briefs."),
        Provider("gpt", ("coder", "explainer"),
                 "api_unverified",
                 "API key entered, test call failed 401; do not route."),
        Provider("manus", ("executor", "deliverable"),
                 "not_connected",
                 "No account/integration; role profile only."),
        Provider("qwen", ("coder", "architect"),
                 "manual_only",
                 "Guest chat; architecture/coding briefs."),
        Provider("grok", ("researcher", "realtime_signal"),
                 "manual_only",
                 "X login session; realtime/social signal briefs."),
        Provider("hermes", ("executor",),
                 "waiting_token",
                 "Waiting for owner's bot/token."),
        Provider("duck", ("critic", "second_opinion"),
                 "manual_only",
                 "Duck.ai guest; private second opinion."),
    ]
    return {p.name: p for p in rows}


# --------------------------------------------------------------------------
# Adapters — the only way an external model may ever be invoked
# --------------------------------------------------------------------------

@dataclass
class Advisory:
    provider: str
    role: str
    text: str
    # Advisory may *request* human review; it may not set a decision.
    # ``claimed_decision`` is recorded only so the verifier can flag
    # and discard an attempted override.
    claimed_decision: Optional[str] = None
    flag_human_review: bool = False


class LocalAdapter:
    """Deterministic advisory: critique checklist + template explainer."""

    name = "local"

    def advise(self, role: str, context: dict) -> Advisory:
        decision = context["decision"]
        codes = ", ".join(context["reason_codes"])
        if role == "critic":
            text = (f"Local critic: decision {decision} follows from "
                    f"[{codes}]; check spender/recipient against an "
                    f"official source you open yourself; unknown "
                    f"selectors and unverified targets stay flagged.")
        elif role == "explainer":
            text = (f"Qovenant policy returned {decision} "
                    f"(risk {context['score']}/100). Findings: {codes}. "
                    f"Nothing was signed or sent; the human decides.")
        elif role == "researcher":
            text = ("Local researcher: no external lookup performed "
                    "(offline). Verify domain, spender, and amount via "
                    "the project's official channel.")
        else:
            text = f"Local {role}: no advisory beyond policy findings [{codes}]."
        return Advisory("local", role, text)


@dataclass
class CallableAdapter:
    """Wrap a caller-supplied callable for a *verified* integration.

    The callable receives (role, redacted_context) and returns either
    a string or an Advisory. Supplying one is the caller's assertion
    that access is verified; this module ships none and reads no keys.
    """

    name: str
    fn: Callable[[str, dict], object]

    def advise(self, role: str, context: dict) -> Advisory:
        out = self.fn(role, context)
        if isinstance(out, Advisory):
            out.provider = self.name
            out.role = role
            return out
        return Advisory(self.name, role, str(out))


# --------------------------------------------------------------------------
# Planner — deterministic decomposition and routing with fallback
# --------------------------------------------------------------------------

# Preferred provider per role, in order. Unavailable entries are
# skipped and recorded; ``local`` is always the final fallback.
ROLE_PREFERENCES = {
    "planner": ("muse", "local"),
    "scanner": ("gemini", "grok", "local"),
    "researcher": ("gemini", "grok", "local"),
    "policy": ("local",),                      # decider: local only, ever
    "critic": ("claude", "duck", "local"),
    "coder": ("gpt", "qwen", "local"),
    "executor": ("manus", "hermes", "local"),
    "explainer": ("gpt", "qwen", "local"),
    "verifier": ("muse", "local"),
}

# Advisory roles run after policy; planner/policy/verifier are control.
ADVISORY_ROLES = ("researcher", "critic", "explainer")


@dataclass
class Step:
    step_id: str
    role: str
    preferred: tuple
    kind: str            # control | policy | advisory


def plan(task_kind: str) -> list:
    """Deterministic plan: planner -> scanner -> policy -> advisory -> verifier."""
    if task_kind not in TASK_KINDS:
        raise ValueError(f"unknown task kind: {task_kind}")
    steps = [
        Step("1-planner", "planner", ROLE_PREFERENCES["planner"], "control"),
        Step("2-scanner", "scanner", ROLE_PREFERENCES["scanner"], "control"),
        Step("3-policy", "policy", ROLE_PREFERENCES["policy"], "policy"),
    ]
    for i, role in enumerate(ADVISORY_ROLES, start=4):
        steps.append(Step(f"{i}-{role}", role, ROLE_PREFERENCES[role], "advisory"))
    steps.append(Step("7-verifier", "verifier",
                      ROLE_PREFERENCES["verifier"], "control"))
    return steps


def _route(step: Step, registry: dict, adapters: dict,
           requested: Optional[set]) -> tuple:
    """Pick (provider_name, adapter_or_None, skipped[list]) for a step.

    A provider is used only if it is callable from code: either the
    local core, or a caller-supplied adapter whose registry status
    the caller has marked callable. Requested-but-unavailable
    providers are recorded as skipped, never silently claimed.
    """
    skipped = []
    for name in step.preferred:
        if requested is not None and name not in requested and name != "local":
            continue
        provider = registry.get(name)
        if name == "local":
            return "local", adapters.get("local", LocalAdapter()), skipped
        if name in adapters and provider is not None \
                and provider.callable_from_code:
            return name, adapters[name], skipped
        if provider is not None:
            skipped.append({"provider": name, "status": provider.status})
    return "local", adapters.get("local", LocalAdapter()), skipped


# --------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------

@dataclass
class MultiAgentResult:
    schema_version: str
    task_kind: str
    decision: str
    score: int
    level: str
    reason_codes: list
    human_interrupt: bool
    human_review_recommended: bool
    plan: list = field(default_factory=list)
    advisories: list = field(default_factory=list)
    verifier: dict = field(default_factory=dict)
    capabilities: dict = field(default_factory=lambda: {
        "wallet": False, "sign": False, "transfer": False,
        "approve": False, "network": False, "secrets": False})
    trace: dict = field(default_factory=dict)
    safe_next_step: str = ""


def _redacted_context(task_kind: str, verdict: dict) -> dict:
    """What an advisory adapter may see: verdict facts only.

    No raw calldata, no claim text, no addresses, no secrets — so a
    future external adapter cannot leak or be injected by the input.
    """
    return {
        "task_kind": task_kind,
        "decision": verdict["decision"],
        "score": verdict["score"],
        "level": verdict["level"],
        "reason_codes": list(verdict["reason_codes"]),
        "function": verdict.get("decoded", {}).get("function", task_kind),
    }


def _is_actual_secret(text: str) -> bool:
    """True only for a secret *value* (private-key shape / mnemonic).

    Claim text that merely *mentions* "seed phrase" is a scam signal
    for the guard rules (``seed_request``), not a secret to refuse.
    """
    import re
    stripped = text.strip()
    if re.fullmatch(r"0x[0-9a-fA-F]{64}", stripped):
        return True
    words = stripped.lower().split()
    return len(words) in (12, 15, 18, 21, 24) and \
        all(re.fullmatch(r"[a-z]{3,8}", w) for w in words)


def _policy_verdict(task_kind: str, payload: dict) -> dict:
    """Run the deterministic core; return a frontier-shaped verdict."""
    if task_kind == "calldata":
        return analyze_guarded(
            payload.get("calldata", ""),
            target_verified=bool(payload.get("target_verified", False)),
            known=payload.get("known"),
            lang=payload.get("lang", "en"))
    if task_kind == "claim":
        text, url = payload.get("text", ""), payload.get("url", "")
        if _is_actual_secret(text) or _is_actual_secret(url):
            return _blocked_secret(task_kind, text or url)
        v = guard_run(text=text, url=url)
        return _shape(task_kind, v.policy, v.score, v.level,
                      [f["code"] for f in v.findings], v.safe_next_step,
                      text + "\n" + url)
    if task_kind == "address":
        recipient = payload.get("recipient", "")
        if secret_tripwire(recipient):
            return _blocked_secret(task_kind, recipient)
        v = guard_run(recipient=recipient, known=payload.get("known"))
        return _shape(task_kind, v.policy, v.score, v.level,
                      [f["code"] for f in v.findings], v.safe_next_step,
                      recipient)
    raise ValueError(f"unknown task kind: {task_kind}")


def _shape(task_kind, decision, score, level, codes, step, raw):
    return {
        "decision": decision, "score": score, "level": level,
        "reason_codes": codes, "decoded": {"function": task_kind,
                                           "selector": ""},
        "safe_next_step": step,
        "trace": {"input_sha256":
                  hashlib.sha256(raw.strip().encode()).hexdigest(),
                  "redacted": True},
    }


def _blocked_secret(task_kind, raw):
    return _shape(task_kind, "BLOCK", 95, "critical",
                  ["secret_input_refused"],
                  "Do not paste a seed phrase or private key anywhere. "
                  "Qovenant never needs it.", raw)


def run_multiagent(task_kind: str, payload: dict, *,
                   adapters: Optional[dict] = None,
                   registry: Optional[dict] = None,
                   requested_providers: Optional[set] = None,
                   max_advisory_calls: int = 3) -> MultiAgentResult:
    """Planner -> policy -> advisory (fallback local) -> verifier.

    ``adapters`` maps provider name -> adapter object with
    ``advise(role, context)``. An adapter is only invoked if the
    registry marks that provider callable; to plug in a verified
    integration, pass a registry copy with that provider's status set
    to ``callable_supplied``. Defaults route everything to local and
    record each unavailable preference as skipped.
    """
    registry = registry or default_registry()
    adapters = dict(adapters or {})
    adapters.setdefault("local", LocalAdapter())
    steps = plan(task_kind)

    # Secret tripwire runs before planning touches any adapter:
    # secret-shaped input never reaches an advisory provider.
    raw_inputs = [str(payload.get(k, "")) for k in
                  ("calldata", "text", "url", "recipient")]
    secret = any(_is_actual_secret(x) or
                 (task_kind == "calldata" and secret_tripwire(x))
                 for x in raw_inputs if x)

    verdict = _policy_verdict(task_kind, payload)
    context = _redacted_context(task_kind, verdict)

    plan_rows, advisories = [], []
    advisory_calls = 0
    for step in steps:
        provider_name, adapter, skipped = _route(
            step, registry, adapters, requested_providers)
        row = {"step_id": step.step_id, "role": step.role,
               "kind": step.kind, "provider": provider_name,
               "skipped_unavailable": skipped, "status": "ok"}
        if step.kind == "advisory":
            if secret:
                row["status"] = "skipped_secret_input"
            elif advisory_calls >= max_advisory_calls:
                row["status"] = "skipped_budget"
            else:
                advisory_calls += 1
                try:
                    adv = adapter.advise(step.role, dict(context))
                except Exception as exc:  # fallback, never crash the gate
                    row["status"] = "fallback_local"
                    row["error"] = type(exc).__name__
                    adv = LocalAdapter().advise(step.role, dict(context))
                    adv.provider = "local"
                advisories.append({
                    "provider": adv.provider, "role": adv.role,
                    "text": adv.text,
                    "claimed_decision": adv.claimed_decision,
                    "flag_human_review": bool(adv.flag_human_review)})
        plan_rows.append(row)

    # Verifier: deterministic decision is final. Advisory overrides
    # are flagged and discarded; disagreement only adds human review.
    overrides = [a for a in advisories
                 if a["claimed_decision"] in DECISIONS
                 and a["claimed_decision"] != verdict["decision"]]
    claimed = {a["claimed_decision"] for a in advisories
               if a["claimed_decision"] in DECISIONS}
    disagreement = len(claimed) > 1 or bool(overrides)
    human_review = bool(disagreement or
                        any(a["flag_human_review"] for a in advisories))
    verifier = {
        "decision_source": "deterministic_policy",
        "advisory_can_override": False,
        "override_attempts_discarded": len(overrides),
        "advisory_disagreement": disagreement,
        "secret_reached_adapter": False,
    }

    result = MultiAgentResult(
        schema_version=SCHEMA_VERSION,
        task_kind=task_kind,
        decision=verdict["decision"],
        score=verdict["score"],
        level=verdict["level"],
        reason_codes=list(verdict["reason_codes"]),
        human_interrupt=verdict["decision"] in ("WARN", "BLOCK"),
        human_review_recommended=human_review,
        plan=plan_rows,
        advisories=advisories,
        verifier=verifier,
        trace=verdict["trace"],
        safe_next_step=verdict["safe_next_step"],
    )
    problems = validate_multiagent(result)
    if problems:  # fail closed
        raise ValueError(f"multiagent result invalid: {problems}")
    return result


def validate_multiagent(result: MultiAgentResult) -> list:
    problems = []
    if result.schema_version != SCHEMA_VERSION:
        problems.append("bad_schema_version")
    if result.decision not in DECISIONS:
        problems.append("bad_decision")
    if not isinstance(result.score, int) or not 0 <= result.score <= 100:
        problems.append("bad_score")
    if not result.reason_codes:
        problems.append("missing_reason_codes")
    if any(result.capabilities.values()):
        problems.append("capability_escalation")
    if result.decision in ("WARN", "BLOCK") and not result.human_interrupt:
        problems.append("missing_human_interrupt")
    roles = [r["role"] for r in result.plan]
    if roles[:1] != ["planner"] or roles[-1:] != ["verifier"]:
        problems.append("plan_must_start_planner_end_verifier")
    if "policy" not in roles:
        problems.append("missing_policy_step")
    for row in result.plan:
        if row["role"] == "policy" and row["provider"] != "local":
            problems.append("policy_must_be_local")
    if result.verifier.get("advisory_can_override"):
        problems.append("advisory_override_enabled")
    if not result.trace.get("redacted"):
        problems.append("trace_not_redacted")
    return problems


def manual_brief(provider: str, task_kind: str, payload: dict) -> str:
    """Redacted brief packet for a manual_only Dewan AI member.

    Contains verdict facts only — never raw input or secrets — so the
    owner can paste it into Gemini/Grok/Qwen/Duck/ChatGPT sessions
    and bring the answer back as advisory. The answer still cannot
    change the deterministic decision.
    """
    registry = default_registry()
    info = registry.get(provider)
    if info is None:
        raise ValueError(f"unknown provider: {provider}")
    verdict = _policy_verdict(task_kind, payload)
    ctx = _redacted_context(task_kind, verdict)
    return (
        f"[Qovenant Guard brief for {provider} — status: {info.status}]\n"
        f"Task: {ctx['task_kind']} check. Deterministic policy already "
        f"decided {ctx['decision']} (risk {ctx['score']}/100, "
        f"{ctx['level']}). Reason codes: {', '.join(ctx['reason_codes'])}.\n"
        f"Ask: critique this verdict, name what a human should verify "
        f"next, and flag anything the rules may have missed. "
        f"Do not ask for seed/private key/wallet access. Your reply is "
        f"advisory only and cannot change the decision."
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Qovenant multi-agent orchestrator (read-only, offline)")
    ap.add_argument("--calldata", default="")
    ap.add_argument("--text", default="")
    ap.add_argument("--url", default="")
    ap.add_argument("--recipient", default="")
    ap.add_argument("--known", default=None)
    ap.add_argument("--target-verified", action="store_true")
    ap.add_argument("--providers", default="",
                    help="comma list requested, e.g. claude,gpt,local")
    ap.add_argument("--show-registry", action="store_true")
    ap.add_argument("--manual-brief", default="",
                    help="provider name; print a redacted brief packet")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    if a.show_registry:
        print(json.dumps(
            {k: {"strengths": list(v.strengths), "status": v.status,
                 "callable_from_code": v.callable_from_code,
                 "note": v.note}
             for k, v in default_registry().items()}, indent=2))
        return 0

    if a.calldata:
        kind, payload = "calldata", {
            "calldata": a.calldata,
            "target_verified": a.target_verified, "known": a.known}
    elif a.recipient:
        kind, payload = "address", {"recipient": a.recipient,
                                    "known": a.known}
    elif a.text or a.url:
        kind, payload = "claim", {"text": a.text, "url": a.url}
    else:
        ap.error("give --calldata, --recipient, or --text/--url")

    if a.manual_brief:
        print(manual_brief(a.manual_brief, kind, payload))
        return 0

    requested = ({p.strip() for p in a.providers.split(",") if p.strip()}
                 if a.providers else None)
    result = run_multiagent(kind, payload, requested_providers=requested)
    if a.json:
        print(json.dumps(result.__dict__, indent=2))
    else:
        print(f"Qovenant multi-agent: {result.decision} "
              f"risk {result.score}/100 ({result.level})")
        for row in result.plan:
            skipped = ", ".join(
                f"{s['provider']}={s['status']}"
                for s in row["skipped_unavailable"])
            print(f"  {row['step_id']}: {row['provider']} "
                  f"[{row['status']}]"
                  + (f" skipped: {skipped}" if skipped else ""))
        for adv in result.advisories:
            print(f"  advisory[{adv['role']}/{adv['provider']}]: {adv['text']}")
        print(f"Safe next step: {result.safe_next_step}")
    return 2 if result.decision == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())
