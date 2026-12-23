# Qovenant Guard — multi-agent orchestrator

Built 22 Dec 2026 on the owner's instruction: combine the strengths of
Muse + Claude + Gemini + GPT + Manus + Qwen + Grok into Qovenant Guard
as a multi-agent system.

## Honest scope first

Models cannot literally be merged into one, and no external API is
claimed as working. What is built is the orchestration architecture
that uses each system's *strength profile* as a role, routes only to
providers that are actually callable, and falls back to the local
deterministic core for everything else. The deterministic policy is
the only decider; every model role is advisory.

| Provider | Strength role | Status 22 Dec 2026 | How it participates today |
|---|---|---|---|
| local core | policy, fallback everything | `local_verified` | Runs offline; sole decider |
| Muse | planner / coordinator / verifier | `manual_only` | Owner's sessions; redacted brief packet |
| Claude | critic / deep reasoner | `api_unverified` (test 401) | Not routed; brief packet only |
| Gemini | researcher / scanner (context, multimodal) | `manual_only` | AI Studio session; brief packet |
| GPT | coder / explainer | `api_unverified` (test 401) | Not routed; brief packet only |
| Manus | executor / deliverable | `not_connected` | Role profile only |
| Qwen | coder / architect | `manual_only` | Guest chat; brief packet |
| Grok | researcher / realtime signal | `manual_only` | X session; brief packet |
| Hermes | executor | `waiting_token` | Waiting for owner's bot/token |
| Duck.ai | critic / second opinion | `manual_only` | Guest; brief packet |

## Pipeline

```
planner -> scanner -> POLICY (local, deterministic, sole decider)
        -> researcher -> critic -> explainer   (advisory, fallback local)
        -> verifier -> human checkpoint (WARN/BLOCK)
```

- **Planner** decomposes deterministically; plan order is locked by tests.
- **Router** picks the first preferred provider that is callable from
  code (`local_verified` or a caller-supplied `callable_supplied`
  adapter). Unavailable preferences are recorded as
  `skipped_unavailable` with their honest status — never silently
  claimed as used.
- **Advisory adapters** receive a redacted context only (decision,
  score, reason codes — no raw calldata/text/addresses/secrets), so a
  future external model cannot leak or be prompt-injected by the input.
- **Verifier** discards any advisory override attempt, flags
  disagreement, and can only add `human_review_recommended`. It can
  never change decision, score, or reason codes.
- **Fallback**: adapter exception, budget exhaustion
  (`max_advisory_calls`), or unavailable provider all fall back to
  the local adapter; the gate never crashes and never waits on a model.
- **Secret tripwire** runs before any adapter: secret-shaped input is
  `BLOCK / secret_input_refused`, advisories are skipped, and the
  secret is never echoed (hash-only trace). Claim text that merely
  *mentions* "seed phrase" stays a guard finding (`seed_request`).

## Run

```bash
python3 qovenant_multiagent.py --show-registry
python3 qovenant_multiagent.py --providers claude,gpt,manus,local \
  --calldata 0x095ea7b3...            # unavailable -> local, recorded
python3 qovenant_multiagent.py --text "..." --url "https://..." --json
python3 qovenant_multiagent.py --manual-brief gemini --text "..."
python3 tests/test_multiagent.py     # 12 tests
```

Exit code `2` means `BLOCK`.

## Plugging in a verified provider later

No keys are read by this module. When an integration is genuinely
verified (test call passes), the caller supplies it in code:

```python
import copy
from qovenant_multiagent import (CallableAdapter, default_registry,
                                 run_multiagent)

registry = copy.deepcopy(default_registry())
registry["claude"].status = "callable_supplied"   # only after a real test
result = run_multiagent(
    "calldata", {"calldata": data},
    adapters={"claude": CallableAdapter("claude", my_verified_call)},
    registry=registry)
```

Until that test passes, the status stays `api_unverified` and the
adapter is never invoked — this is locked by
`test_unverified_adapter_never_called`.

## What this is not

- Not a merged supermodel; not Muse+Claude+GPT weights combined.
- Not connected to Claude/GPT/Manus/Hermes APIs today.
- Not a signer/trader: no wallet, signing, transfer, approval
  execution, auto-revoke, or secrets — capabilities are all `false`
  and validated on every result.
- Advisory disagreement never upgrades/downgrades the verdict; it
  only asks a human to look.
