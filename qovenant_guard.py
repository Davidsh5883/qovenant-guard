#!/usr/bin/env python3
"""Qovenant Guard — deterministic pre-sign policy gate (prototype).

Non-custodial, read-only, offline. It inspects a claim link, claim text,
or a described wallet action BEFORE the user signs, and returns a risk
score (0-100), explainable findings, and a policy verdict:
ALLOW_WITH_CAUTION / WARN / BLOCK.

Hard policy (never overridden by a score):
- Any request for a seed phrase / private key / password  -> BLOCK
- Unlimited token approval to an unverified spender       -> BLOCK
- "Deposit to claim / unlock" payment demands             -> BLOCK
- Recipient address that only look-alike-matches a known
  address (address poisoning shape)                       -> BLOCK

It never connects a wallet, never asks for secrets, never signs, and
never declares anything "guaranteed safe". Scores are a transparent
heuristic, not a probability of loss.

Terminal 3 integration point (not yet wired): each check is designed to
run as a scoped, revocable delegated call under a Terminal 3 DID
(member-delegation), so the agent acts only on permission the user
granted for this one function — see README "Terminal 3 status".
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "rb.gy", "cutt.ly", "s.id"}
SEED_PATTERNS = [
    r"seed phrase", r"recovery phrase", r"mnemonic", r"private key",
    r"kata sandi dompet", r"frasa pemulihan",
]
DEPOSIT_PATTERNS = [
    r"deposit (to|first|now)", r"deposit .* to (claim|unlock|activate|verify|withdraw)",
    r"send .* to (claim|unlock|activate|verify)",
    r"pay .* (gas|fee) to claim", r"top ?up to (claim|withdraw)",
]
URGENCY_PATTERNS = [
    r"within \d+ minutes", r"hurry", r"last chance", r"expires (soon|today)",
    r"only \d+ (spots|left)", r"act now",
]
REWARD_PATTERNS = [
    r"guaranteed (profit|return|airdrop)", r"free \d+ (eth|btc|sol|usdt)",
    r"double your", r"100% (safe|guaranteed)",
]
APPROVAL_PATTERNS = [
    r"unlimited approval", r"approve all", r"setapprovalforall",
    r"approve .* unlimited", r"sign .* to verify (your )?wallet",
]


@dataclass
class Finding:
    code: str
    severity: str  # info | warn | critical
    points: int
    message: str


@dataclass
class Verdict:
    score: int
    level: str  # low | medium | high | critical
    policy: str  # ALLOW_WITH_CAUTION | WARN | BLOCK
    findings: list = field(default_factory=list)
    safe_next_step: str = ""


def _scan(patterns, text, code, severity, points, message, out):
    for pat in patterns:
        if re.search(pat, text, re.IGNORECASE):
            out.append(Finding(code, severity, points, message))
            return True
    return False


def check_text(text: str) -> list[Finding]:
    f: list[Finding] = []
    _scan(SEED_PATTERNS, text, "seed_request", "critical", 60,
          "Asks for a seed phrase / private key. No legitimate claim ever needs it.", f)
    _scan(DEPOSIT_PATTERNS, text, "deposit_to_claim", "critical", 50,
          "Demands a deposit/payment to claim or unlock funds — classic drainer shape.", f)
    _scan(APPROVAL_PATTERNS, text, "dangerous_approval", "critical", 45,
          "Pushes an unlimited / approve-all wallet approval.", f)
    _scan(URGENCY_PATTERNS, text, "false_urgency", "warn", 15,
          "Uses time pressure to stop you checking.", f)
    _scan(REWARD_PATTERNS, text, "unrealistic_reward", "warn", 15,
          "Promises guaranteed / unrealistic rewards.", f)
    return f


def check_url(url: str) -> list[Finding]:
    f: list[Finding] = []
    p = urlparse(url if "://" in url else "https://" + url)
    host = (p.hostname or "").lower()
    if not host:
        return [Finding("unparseable_url", "warn", 20, "URL could not be parsed.")]
    if p.scheme != "https":
        f.append(Finding("not_https", "warn", 15, "Link is not HTTPS."))
    if host in SHORTENERS:
        f.append(Finding("url_shortener", "warn", 20,
                         "Shortened link hides the real destination."))
    if host.startswith("xn--") or ".xn--" in host:
        f.append(Finding("punycode_host", "critical", 40,
                         "Punycode host can impersonate a known brand."))
    labels = host.split(".")
    if len(labels) >= 4:
        f.append(Finding("deep_subdomain", "warn", 15,
                         "Deep subdomain chain — brand name may be faked in a subdomain."))
    if re.search(r"(claim|airdrop|reward|bonus|free)", host):
        f.append(Finding("claim_bait_domain", "warn", 15,
                         "Domain itself is claim/airdrop bait wording."))
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        f.append(Finding("raw_ip_host", "critical", 40,
                         "Raw IP address host — no accountable domain."))
    return f


def check_address(recipient: str, known: str | None) -> list[Finding]:
    """Address-poisoning shape: same prefix+suffix as a known address,
    different middle. Exact match is fine; unrelated address is info."""
    f: list[Finding] = []
    r, k = recipient.strip().lower(), (known or "").strip().lower()
    if k and r != k and len(r) == len(k) and len(r) >= 12 \
            and r[:6] == k[:6] and r[-4:] == k[-4:]:
        f.append(Finding("address_lookalike", "critical", 55,
                         "Recipient only look-alike-matches your known address "
                         "(same start/end, different middle) — address poisoning shape."))
    return f


def check_approval(spender_verified: bool, unlimited: bool) -> list[Finding]:
    f: list[Finding] = []
    if unlimited and not spender_verified:
        f.append(Finding("unlimited_unverified_spender", "critical", 60,
                         "Unlimited approval to an unverified spender can drain the token later."))
    elif unlimited:
        f.append(Finding("unlimited_approval", "warn", 20,
                         "Unlimited approval: prefer an exact-amount approval you can revoke."))
    elif not spender_verified:
        f.append(Finding("unverified_spender", "warn", 15,
                         "Spender contract is not verified/known."))
    return f


def verdict(findings: list[Finding]) -> Verdict:
    score = min(100, sum(x.points for x in findings))
    critical = any(x.severity == "critical" for x in findings)
    if critical:
        score = max(score, 70)
    level = ("critical" if score >= 70 else "high" if score >= 45
             else "medium" if score >= 20 else "low")
    policy = "BLOCK" if critical else "WARN" if score >= 20 else "ALLOW_WITH_CAUTION"
    step = {
        "BLOCK": "Do not sign or send. Verify only through the project's official channel you open yourself.",
        "WARN": "Pause. Open the official site/app yourself (not this link) and compare domain, spender, and amount.",
        "ALLOW_WITH_CAUTION": "No known scam signal found — that is not a guarantee. Still compare the full address and amount before signing.",
    }[policy]
    return Verdict(score, level, policy, [asdict(x) for x in findings], step)


def run(text: str = "", url: str = "", recipient: str = "",
        known: str | None = None, spender_verified: bool = False,
        unlimited: bool = False, approval: bool = False) -> Verdict:
    findings: list[Finding] = []
    if text:
        findings += check_text(text)
    if url:
        findings += check_url(url)
    if recipient:
        findings += check_address(recipient, known)
    if approval:
        findings += check_approval(spender_verified, unlimited)
    if not findings:
        findings.append(Finding("no_signal", "info", 0,
                                "No known scam signal in the checked input."))
    return verdict(findings)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Qovenant Guard pre-sign policy gate")
    ap.add_argument("--text", default="", help="claim/announcement text to inspect")
    ap.add_argument("--url", default="", help="claim link to inspect (shape only, never fetched)")
    ap.add_argument("--recipient", default="", help="recipient address about to be paid")
    ap.add_argument("--known", default=None, help="your known-good address to compare against")
    ap.add_argument("--approval", action="store_true", help="the action is a token approval")
    ap.add_argument("--unlimited", action="store_true", help="approval amount is unlimited")
    ap.add_argument("--spender-verified", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    v = run(a.text, a.url, a.recipient, a.known, a.spender_verified,
            a.unlimited, a.approval)
    if a.json:
        print(json.dumps(asdict(v), indent=2))
    else:
        print(f"Qovenant Guard: {v.policy}  risk {v.score}/100 ({v.level})")
        for x in v.findings:
            print(f"  [{x['severity'].upper()} +{x['points']}] {x['code']}: {x['message']}")
        print(f"Safe next step: {v.safe_next_step}")
    return 2 if v.policy == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())
