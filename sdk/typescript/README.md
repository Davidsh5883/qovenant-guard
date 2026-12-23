# @qovenant/guard — TypeScript SDK

Deterministic, non-custodial, **read-only, offline** pre-sign policy gate
for wallet actions. TypeScript port of the Qovenant Guard Python core
(`qovenant_guard.py`, `qovenant_agent.py`, `qovenant_frontier.py`) with
identical policy and scoring. Zero dependencies.

It never connects a wallet, never asks for secrets, never signs, never
sends, and never declares anything "guaranteed safe". Scores are a
transparent heuristic, not a probability of loss.

## Policy (identical to the Python core)

| Condition | Decision |
|---|---|
| Any `critical` finding | `BLOCK`, score raised to at least 70 |
| Otherwise, score ≥ 20 | `WARN` |
| Otherwise | `ALLOW_WITH_CAUTION` |

Levels: `critical` ≥ 70, `high` ≥ 45, `medium` ≥ 20, else `low`.

Hard blocks include: seed-phrase / private-key requests, deposit-to-claim
demands, unlimited approval or permit to an unverified spender,
`setApprovalForAll` to an unverified operator, address-lookalike
recipients (address-poisoning shape), punycode / raw-IP claim hosts, and
malformed calldata (fail closed). Unknown selectors `WARN`.

## Requirements

Node ≥ 24. The source uses only erasable TypeScript syntax (no `enum`,
`namespace`, or parameter properties), so Node runs it directly via type
stripping — no build step.

## Usage

```ts
import {
  analyzeCalldata,
  analyzeGuarded,
  checkApproval,
  checkAddress,
  checkClaim,
  secretTripwire,
} from "@qovenant/guard";

// 1. Calldata -> decoded action + verdict
const result = analyzeCalldata(calldata, {
  targetVerified: false, // is the spender/operator known-good?
  known: "0x…",          // your known-good recipient, for lookalike checks
  lang: "en",            // explanation language: "en" | "id"
});
result.decision;      // "ALLOW_WITH_CAUTION" | "WARN" | "BLOCK"
result.score;         // 0–100
result.decoded;       // { function, selector, args, malformed, detail }
result.findings;      // [{ code, severity, points, message }]
result.capabilities;  // all false: wallet/sign/transfer/approve/network/secrets

// 2. Structured, checkpointed verdict (verdict.schema.json, qovenant.verdict/1)
const guarded = analyzeGuarded(calldata);
guarded.schema_version;        // "qovenant.verdict/1"
guarded.human_interrupt;       // true on WARN/BLOCK: pause for a human
guarded.checkpoint;            // { id, status, human_decision, executed: false }
guarded.trace.input_sha256;    // redacted trace: hash only, no calldata

// 3. Claim text / link shape (never fetched)
checkClaim({ text: "…", url: "https://…" });   // -> Verdict { policy, … }

// 4. Described actions
checkAddress(recipient, knownAddress);          // lookalike -> BLOCK
checkApproval({ spenderVerified: false, unlimited: true }); // -> BLOCK

// 5. Secret tripwire: refuse secret-shaped input before processing
secretTripwire(input); // "secret_input_refused" | null (input never echoed)
```

Decoded amount-like args (`amount`, `value`, `deadline`, `v`) are
`bigint`, or the string `"unlimited"` for `MAX_UINT256`. Note that
`JSON.stringify` cannot serialize `bigint` — convert first if needed.
`analyzeGuarded` output is plain JSON.

Decoded selectors: `approve` (`095ea7b3`), `transfer` (`a9059cbb`),
`transferFrom` (`23b872dd`), `setApprovalForAll` (`a22cb465`),
`permit` (`d505accf`).

Also exported: `decodeCalldata`, `verdict`, `validateStructured`,
`resumeCheckpoint` (records a human decision on an interrupted
checkpoint; executes nothing), `sha256Hex` (pure, synchronous SHA-256),
`SCHEMA_VERSION`, `MAX_UINT256`.

## Test

```sh
npm test        # node --test test/sdk.test.ts
```

## Limits

Prototype heuristic, local allowlist of 5 selectors, no network, no
reputation data. `ALLOW_WITH_CAUTION` means "no known signal found",
never "safe". The human always makes the final decision.
