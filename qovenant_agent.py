#!/usr/bin/env python3
"""Qovenant Agent — local, read-only, deterministic pre-sign agent.

Pipeline: calldata decoder -> deterministic policy -> template explainer.
No wallet, signing, transfer, approval execution, secrets, or network.
An LLM may later explain these facts, but cannot change the decision.
"""
from __future__ import annotations
import argparse, json, sys
from dataclasses import asdict, dataclass, field
from qovenant_guard import check_address, verdict, Finding

MAX_UINT256 = (1 << 256) - 1
SELECTORS = {
    "095ea7b3": ("approve", ("spender", "amount")),
    "a9059cbb": ("transfer", ("recipient", "amount")),
    "23b872dd": ("transferFrom", ("from", "recipient", "amount")),
    "a22cb465": ("setApprovalForAll", ("operator", "approved")),
    "d505accf": ("permit", ("owner", "spender", "value", "deadline", "v", "r", "s")),
}

@dataclass
class Decoded:
    function: str
    selector: str
    args: dict = field(default_factory=dict)
    malformed: bool = False
    detail: str = ""

@dataclass
class AgentResult:
    decision: str
    score: int
    level: str
    decoded: dict
    findings: list
    explanation: str
    safe_next_step: str
    capabilities: dict = field(default_factory=lambda: {
        "wallet": False, "sign": False, "transfer": False,
        "approve": False, "network": False, "secrets": False})

def _word(data: bytes, i: int) -> bytes:
    return data[i*32:(i+1)*32]

def _address(word: bytes) -> str:
    return "0x" + word[-20:].hex()

def decode_calldata(calldata: str) -> Decoded:
    raw = calldata.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if not raw or len(raw) % 2:
        return Decoded("malformed", "", malformed=True, detail="empty or odd-length hex")
    try:
        data = bytes.fromhex(raw)
    except ValueError:
        return Decoded("malformed", "", malformed=True, detail="not hex")
    if len(data) < 4:
        return Decoded("malformed", raw, malformed=True, detail="shorter than selector")
    selector = data[:4].hex()
    if selector not in SELECTORS:
        return Decoded("unknown", selector, detail="selector not in local allowlist")
    name, fields = SELECTORS[selector]
    body = data[4:]
    if len(body) < 32 * len(fields):
        return Decoded(name, selector, malformed=True,
                       detail=f"expected {len(fields)} words, got {len(body)//32}")
    args = {}
    for i, f in enumerate(fields):
        w = _word(body, i)
        if f in {"spender", "recipient", "from", "operator", "owner"}:
            args[f] = _address(w)
        elif f == "approved":
            args[f] = int.from_bytes(w, "big") != 0
        elif f in {"r", "s"}:
            args[f] = "0x" + w.hex()
        else:
            v = int.from_bytes(w, "big")
            args[f] = "unlimited" if v == MAX_UINT256 else v
    return Decoded(name, selector, args)

def policy(decoded: Decoded, *, target_verified=False, known=None) -> list[Finding]:
    f = []
    if decoded.malformed:
        return [Finding("malformed_calldata", "critical", 70,
                        "Calldata is malformed; fail closed and do not sign.")]
    if decoded.function == "unknown":
        return [Finding("unknown_selector", "warn", 35,
                        "Unknown function selector; local agent cannot explain this action.")]
    a = decoded.args
    if decoded.function in {"approve", "permit"}:
        unlimited = a.get("amount") == "unlimited" or a.get("value") == "unlimited"
        if unlimited and not target_verified:
            f.append(Finding("unlimited_unverified_spender", "critical", 60,
                             "Unlimited approval/permit to an unverified spender."))
        elif unlimited:
            f.append(Finding("unlimited_approval", "warn", 20,
                             "Unlimited approval; prefer exact amount."))
        elif not target_verified:
            f.append(Finding("unverified_spender", "warn", 15,
                             "Spender is not verified/known."))
    if decoded.function == "setApprovalForAll" and a.get("approved"):
        if not target_verified:
            f.append(Finding("approval_for_all_unverified", "critical", 65,
                             "Approval-for-all to an unverified operator."))
        else:
            f.append(Finding("approval_for_all", "warn", 30,
                             "Approval-for-all grants broad NFT control."))
    recipient = a.get("recipient")
    if recipient:
        f += check_address(recipient, known)
    if not f:
        f.append(Finding("no_signal", "info", 0,
                         "No known policy violation in decoded action."))
    return f

def explain(result_decision: str, decoded: Decoded, findings, lang="en") -> str:
    codes = ", ".join(x.code for x in findings)
    if lang == "id":
        return (f"Agent membaca fungsi {decoded.function} dan policy lokal memberi "
                f"{result_decision}. Temuan: {codes}. Agent tidak menandatangani "
                f"atau mengirim apa pun; keputusan akhir tetap manusia.")
    return (f"Agent decoded {decoded.function}; local policy returned "
            f"{result_decision}. Findings: {codes}. Agent signs and sends "
            f"nothing; the human makes the final decision.")

def analyze(calldata: str, *, target_verified=False, known=None, lang="en") -> AgentResult:
    decoded = decode_calldata(calldata)
    findings = policy(decoded, target_verified=target_verified, known=known)
    v = verdict(findings)
    return AgentResult(v.policy, v.score, v.level, asdict(decoded),
                       [asdict(x) for x in findings],
                       explain(v.policy, decoded, findings, lang), v.safe_next_step)

def _addr_word(addr: str) -> str:
    return addr[2:].rjust(64, "0")

def _uint_word(v: int) -> str:
    return f"{v:064x}"

BENCHMARK = [
    ("unlimited-approve-unverified",
     "0x095ea7b3" + _addr_word("0x1111111111111111111111111111111111111111") + _uint_word(MAX_UINT256),
     {}, "BLOCK"),
    ("exact-approve-verified",
     "0x095ea7b3" + _addr_word("0x1111111111111111111111111111111111111111") + _uint_word(100),
     {"target_verified": True}, "ALLOW_WITH_CAUTION"),
    ("approval-for-all-unverified",
     "0xa22cb465" + _addr_word("0x2222222222222222222222222222222222222222") + _uint_word(1),
     {}, "BLOCK"),
    ("unknown-selector", "0xdeadbeef" + _uint_word(1), {}, "WARN"),
    ("malformed", "0x095ea7b3", {}, "BLOCK"),
    ("transfer-lookalike",
     "0xa9059cbb" + _addr_word("0xabcdef0000000000000000000000000000cdef01") + _uint_word(1),
     {"known": "0xabcdef0123456789abcdef0123456789abcdef01"}, "BLOCK"),
]

def run_benchmark() -> dict:
    rows = []
    for name, data, kw, expected in BENCHMARK:
        got = analyze(data, **kw).decision
        rows.append({"case": name, "expected": expected, "got": got, "pass": got == expected})
    return {"passed": sum(r["pass"] for r in rows), "total": len(rows), "rows": rows}

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Qovenant Agent (read-only, offline)")
    ap.add_argument("--calldata", default="")
    ap.add_argument("--target-verified", action="store_true")
    ap.add_argument("--known", default=None)
    ap.add_argument("--lang", choices=["en", "id"], default="en")
    ap.add_argument("--benchmark", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.benchmark:
        result = run_benchmark()
        print(json.dumps(result, indent=2))
        return 0 if result["passed"] == result["total"] else 1
    if not a.calldata:
        ap.error("--calldata is required unless --benchmark is used")
    r = analyze(a.calldata, target_verified=a.target_verified, known=a.known, lang=a.lang)
    if a.json:
        print(json.dumps(asdict(r), indent=2))
    else:
        print(f"Qovenant Agent: {r.decision} risk {r.score}/100 ({r.level})")
        print(f"Decoded: {r.decoded['function']} {r.decoded['args']}")
        print(r.explanation)
        print(f"Safe next step: {r.safe_next_step}")
    return 2 if r.decision == "BLOCK" else 0

if __name__ == "__main__":
    sys.exit(main())
