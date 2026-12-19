#!/usr/bin/env python3
"""Offline tests — no network, no wallet, no funds."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from qovenant_guard import run  # noqa: E402

KNOWN = "0xabcdef0123456789abcdef0123456789abcdef01"  # synthetic
LOOKALIKE = "0xabcdef0000000000000000000000000000cdef01"  # same head/tail, fake middle


def test_seed_request_blocks():
    v = run(text="Enter your seed phrase within 10 minutes to claim")
    assert v.policy == "BLOCK" and v.score >= 70


def test_deposit_to_claim_blocks():
    v = run(text="Deposit 0.1 ETH to unlock your airdrop reward")
    assert v.policy == "BLOCK"


def test_unlimited_unverified_approval_blocks():
    v = run(approval=True, unlimited=True, spender_verified=False)
    assert v.policy == "BLOCK"


def test_address_lookalike_blocks():
    v = run(recipient=LOOKALIKE, known=KNOWN)
    assert v.policy == "BLOCK"


def test_exact_known_address_ok():
    v = run(recipient=KNOWN, known=KNOWN)
    assert v.policy == "ALLOW_WITH_CAUTION" and v.score == 0


def test_shortener_and_bait_domain_warns():
    v = run(url="https://bit.ly/free-airdrop-claim")
    assert v.policy in ("WARN", "BLOCK") and v.score >= 20


def test_plain_official_style_text_low():
    v = run(text="Monthly community update and roadmap discussion.",
            url="https://example.org/blog/update")
    assert v.policy == "ALLOW_WITH_CAUTION"


def test_never_guarantees_safety():
    v = run(text="hello")
    assert "not a guarantee" in v.safe_next_step


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("PASS", t.__name__)
    print(f"All {len(tests)} offline tests passed.")
