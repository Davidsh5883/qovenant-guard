# Qovenant Agent

Local AI-agent module for Qovenant Guard. It is deliberately read-only:
decoder → deterministic policy → template explainer → human decision.

## Safety contract

- No wallet connection, seed/private key, signing, transfer, approval execution, or network by default.
- Unknown selectors warn; malformed calldata blocks (fail closed).
- Unlimited approve/permit or approval-for-all to an unverified target blocks.
- An LLM may explain structured findings later, but cannot override policy.

## Run

```bash
python3 qovenant_agent.py --benchmark
python3 qovenant_agent.py --calldata 0x095ea7b3... --json
python3 qovenant_agent.py --calldata 0x... --target-verified --lang id
python3 tests/test_agent.py
python3 tests/test_guard.py
python3 benchmark.py --pass-k 3   # 50 vectors, stable
python3 qovenant_mcp.py           # MCP stdio server, 4 read-only tools
python3 qovenant_multiagent.py --show-registry  # honest provider status
python3 tests/test_multiagent.py  # planner/verifier/fallback, 12 tests
cd sdk/typescript && npm test     # TS SDK, parity 50/50 vs vectors
```

Exit code `2` means `BLOCK`; calling agents must stop.

## Integration status

Done (22 Dec 2026): MCP server, 50-case benchmark, TypeScript
SDK, multi-agent orchestrator (planner/verifier, provider registry
with honest statuses, local fallback — Claude/GPT API unverified,
Manus not connected, Hermes waiting token; see
`docs/MULTI-AGENT.md`). Still next:

1. Permit2/multicall decoder; Go SDK.
2. Add GoPlus/Tenderly as optional opt-in signals; never as sole verdict.
3. Wrap `analyze()` behind Terminal 3 scoped delegation after SDK wiring
   (DID/credits claimed; delegation not wired yet).
4. Add ElizaOS/Fetch adapters outside the policy core, with wallet plugins disabled.
