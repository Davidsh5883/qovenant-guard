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
```

Exit code `2` means `BLOCK`; calling agents must stop.

## Integration next

1. Review locally, then copy into the public repo only after owner approval.
2. Add GoPlus/Tenderly as optional opt-in signals; never as sole verdict.
3. Wrap `analyze()` behind Terminal 3 scoped delegation after DID/credits exist.
4. Add ElizaOS/Fetch adapters outside the policy core, with wallet plugins disabled.
