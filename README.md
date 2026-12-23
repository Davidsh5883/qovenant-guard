# Qovenant Guard — a pre-sign policy gate for wallet actions

**Who it is for:** anyone about to click a crypto claim link, approve a
token, or send to an address — who wants a plain-language second opinion
*before* signing, without connecting a wallet.

Qovenant Guard is a non-custodial trust/security agent prototype. It
inspects a claim link (shape only — never fetched), claim/announcement
text, a described token approval, and a recipient address, then returns
an explainable risk score (0–100), the exact findings behind it, and a
policy verdict: `ALLOW_WITH_CAUTION`, `WARN`, or `BLOCK`.

## Safety first

- **No wallet connection, no seed phrase, no private key, no signing,
  no deposit, no custody.** If anything asks you for those, Guard blocks.
- **Hard policy, not just a score:** seed/private-key requests,
  deposit-to-claim demands, unlimited approvals to unverified spenders,
  and address-poisoning look-alikes are always `BLOCK`.
- **Never "guaranteed safe".** A clean result means no known scam signal
  was found in the checked input — nothing more.
- Scores are a transparent heuristic, not a probability of loss, and
  this is not a security audit. No "quantum-proof" claim is made.

## How to run

Requirements: Python 3.10+ (standard library only — nothing to install).

```bash
# Inspect claim text + link shape
python3 qovenant_guard.py --text "Enter your seed phrase within 10 minutes to claim" --url "https://bit.ly/claim-now"

# Inspect a token approval you are about to sign
python3 qovenant_guard.py --approval --unlimited            # unverified spender -> BLOCK
python3 qovenant_guard.py --approval --spender-verified     # exact amount, known spender

# Address-poisoning check against an address you trust
python3 qovenant_guard.py --recipient 0x... --known 0x...

# Machine-readable output
python3 qovenant_guard.py --text "..." --json

# Offline unit tests (no network, no wallet, no funds)
python3 tests/test_guard.py

# 50-case benchmark (Pass^k stability) and MCP server for other agents
python3 benchmark.py --pass-k 3
python3 qovenant_mcp.py          # stdio JSON-RPC, read-only tools

# Multi-agent orchestrator: planner/verifier + honest provider registry
# (Claude/GPT API unverified, Manus not connected -> local fallback)
python3 qovenant_multiagent.py --show-registry
python3 qovenant_multiagent.py --providers claude,gpt,local --calldata 0x...

# TypeScript SDK (zero dependencies, Node >= 24)
cd sdk/typescript && npm test
```

Exit code `2` means policy `BLOCK`, so Guard can gate a script/agent
workflow: a downstream agent must stop, not retry around it.

See `examples/example-output.txt` for captured real output (19 Dec 2026:
8/8 offline tests pass). See `docs/INTEGRATION.md` for the MCP server,
the 50-case benchmark, and the TypeScript SDK (parity-verified 50/50
against the same vectors).

## What it checks

| Area | Signals |
|---|---|
| Claim text | seed/private-key request, deposit-to-claim, unlimited/approve-all push, false urgency, guaranteed-reward promises |
| Link shape | URL shortener, punycode host, deep-subdomain brand faking, claim-bait domain, raw-IP host, non-HTTPS |
| Approval | unlimited amount, unverified spender |
| Recipient | look-alike of a known address (same head/tail, different middle) |

## Architecture

```
user / calling agent
        |  link, text, approval description, recipient (no secrets, ever)
        v
+-------------------+   deterministic rules, explainable findings
|  Qovenant Guard   |   link inspector · claim-text inspector
|  policy gate      |   approval inspector · address inspector
+-------------------+
        |  score + findings + ALLOW_WITH_CAUTION / WARN / BLOCK
        v
user decides — Guard never signs for them
```

The verdict is computed by deterministic rules; an LLM layer may only
*explain* findings in plain language, never invent or override the score
or the hard policy. Checked text is treated as data, not instructions.

## Terminal 3 status (honest)

Designed for the Terminal 3 Developer Platform model: each check should
run as a scoped, revocable **member-delegation** call under a Terminal 3
DID (`did:t3n:...`), so the agent holds no standing access — only the
one function the user granted, for the hosts the user allowed, revocable
at any time. **That SDK integration is not wired yet**: a Terminal 3 DID
and sandbox credits have been claimed, but no delegated call runs today,
and the grant submission is made without SDK integration, stated plainly.
The local policy engine above — now with MCP server, 50-case benchmark,
and TypeScript SDK — is the part that works today, with tests. Next step:
authenticate with `@terminal3/t3n-sdk`, register the agent DID, and expose
`check_*` as delegated functions, then measure real usage via credits
consumed across unique DIDs — no user or traction numbers are claimed
before that exists.

## Honest status / limitations

- Working today: offline CLI policy gate, calldata decoder agent,
  structured verdicts with secret tripwire + human checkpoint, MCP
  server (4 read-only tools), 50-case benchmark (Pass^3 stable),
  TypeScript SDK at parity with the Python core, JSON output,
  multi-agent orchestrator (planner -> policy -> advisory -> verifier,
  provider registry with honest statuses, local fallback; no external
  model API is connected or claimed — see `docs/MULTI-AGENT.md`).
  Tests: guard 8, agent 6, frontier 9, benchmark 4, MCP 10, SDK 16,
  multiagent 12.
- Not yet: Terminal 3 SDK delegation, hosted web UI, Permit2/multicall
  decoding, on-chain contract/approval lookups, domain-reputation
  feeds, user dashboard, external audit.
- Builder: Pak Han (Indonesia), GitHub `Davidsh5883`. Adult, no formal
  employment history claimed; volunteer work in crypto projects and
  community safety education. This is an early prototype, not a product
  with users — stated plainly so judges can weigh it as such.

## Roadmap

1. Terminal 3 ADK integration: DID identity, scoped member-delegation
   per check function, credit-metered usage, user analytics dashboard.
2. Hosted checker page + Telegram bot front-end (paste link/text).
3. On-chain approval inventory (read-only, by public address) and
   revoke guidance; domain-reputation data partners.
4. Bahasa Indonesia + English plain-language verdicts for first-time
   wallet users in Southeast Asia.

## License

MIT. See `LICENSE`.
