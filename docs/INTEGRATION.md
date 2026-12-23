# Qovenant Guard — integration guide (MCP · benchmark · SDK)

All three surfaces wrap the same deterministic, read-only policy core.
No wallet, signing, transfer, approval execution, secrets, or network.
An LLM may explain a verdict; it can never change one.

## 1. MCP server (for other agents)

Stdio, newline-delimited JSON-RPC 2.0, Python standard library only.

```bash
python3 ~/workspace/qovenant-guard-work/qovenant_mcp.py
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "qovenant-guard": {
      "command": "python3",
      "args": ["/home/hatch/workspace/qovenant-guard-work/qovenant_mcp.py"]
    }
  }
}
```

Tools (all `readOnlyHint: true`, `destructiveHint: false`,
`openWorldHint: false`):

| Tool | Arguments | Returns |
|---|---|---|
| `qovenant_check_calldata` | `calldata`, `target_verified?`, `known?`, `lang?` | Structured verdict (`qovenant.verdict/1`), hash-only trace |
| `qovenant_check_claim` | `text?`, `url?` (at least one) | Guard verdict; URL shape only, never fetched |
| `qovenant_check_address` | `recipient`, `known?` | Address-poisoning look-alike check |
| `qovenant_benchmark` | — | Built-in 6-case benchmark result |

Secret-shaped input is refused with `BLOCK / secret_input_refused` and is
never echoed back, including in error messages (errors name fields, not
values). Invalid arguments fail closed with JSON-RPC `-32602`.

## 2. Benchmark — 50 vectors

```bash
python3 benchmark.py            # JSON report, exit 1 on any failure
python3 benchmark.py --pass-k 3  # + stability (Pass^k)
```

`benchmark/vectors.json` holds exactly 50 cases (20 calldata, 20 guard,
10 guarded) with the expected decision derived from the policy by hand:
any critical finding → `BLOCK`; otherwise score ≥ 20 → `WARN`; otherwise
`ALLOW_WITH_CAUTION`. Distribution: BLOCK 20, ALLOW_WITH_CAUTION 19,
WARN 11 — the single-signal 15-point boundary cases are included on
purpose so the WARN threshold is locked by tests. The runner never echoes
vector inputs, so dummy secrets stay out of reports.

## 3. TypeScript SDK

Zero dependencies, Node ≥ 24 (runs the TypeScript source directly).

```ts
import { analyzeGuarded, checkClaim } from "./sdk/typescript/src/index.ts";

const verdict = analyzeGuarded(calldata);        // structured, schema-shaped
const claim = checkClaim({ text, url });          // link/text inspection
```

API: `analyzeCalldata`, `analyzeGuarded`, `checkClaim`, `checkAddress`,
`checkApproval`, `secretTripwire`, plus `decodeCalldata`, `verdict`,
`validateStructured`, `resumeCheckpoint`, `sha256Hex`. Policy and scoring
mirror the Python core exactly; parity is verified against all 50
benchmark vectors (50/50) and the guarded output is byte-identical to
Python for the same input, including checkpoint id and input hash.
Decoded amounts are `bigint` (or the string `"unlimited"`), so use
`analyzeGuarded` when you need pure JSON.

```bash
cd sdk/typescript && npm test   # 16 tests, node:test
```

## 4. Test everything

```bash
for t in tests/test_*.py; do python3 "$t"; done  # guard 8, agent 6, frontier 9, benchmark 4, MCP 10
python3 benchmark.py --pass-k 3                  # 50/50, stable
cd sdk/typescript && npm test                    # 16/16
```

## Honest limits

- Local prototype, solo builder. No users, traction, revenue, or external
  audit is claimed; this is not a security audit and never "guaranteed
  safe".
- Decoder covers five selectors (approve, transfer, transferFrom,
  setApprovalForAll, permit); unknown selectors `WARN`, malformed
  calldata `BLOCK` (fail closed). No Permit2/multicall decoding yet.
- No on-chain lookups, domain-reputation feeds, or simulation yet —
  spender verification is a caller-supplied flag, not a lookup.
- Terminal 3: DID and sandbox credits claimed; SDK delegation is not
  wired. The grant submission goes in without SDK integration, stated
  plainly in the submission text.
- Next gaps, in order: Permit2/multicall decoder, Go SDK, hosted checker
  + Telegram bot, opt-in simulation, external audit before any paid API.
