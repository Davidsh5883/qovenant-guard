#!/usr/bin/env python3
"""Benchmark tests: 50 vectors, unique ids, all pass, Pass^3 stable.

Offline and read-only, like the rest of Qovenant Guard.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import benchmark  # noqa: E402

DECISIONS = {"ALLOW_WITH_CAUTION", "WARN", "BLOCK"}
KINDS = {"calldata", "guard", "guarded"}


def test_exactly_50_vectors():
    assert len(benchmark.load_vectors()) == 50


def test_vector_ids_unique_and_well_formed():
    vectors = benchmark.load_vectors()
    ids = [v["id"] for v in vectors]
    assert len(set(ids)) == len(ids)
    for v in vectors:
        assert v["kind"] in KINDS
        assert v["expected_decision"] in DECISIONS
        assert isinstance(v["input"], dict) and v["note"]


def test_all_vectors_pass():
    result = benchmark.run_benchmark()
    failures = [r for r in result["rows"] if not r["pass"]]
    assert not failures, failures
    assert result["passed"] == result["total"] == 50


def test_pass_k_3_stable():
    result = benchmark.run_pass_k(3)
    assert result["stable"] and result["pass_k"]
    assert result["passed"] == result["total"] == 50


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("PASS", t.__name__)
    print(f"All {len(tests)} benchmark tests passed.")
