#!/usr/bin/env python3
"""Qovenant Guard benchmark runner — 50 fixed vectors, offline, read-only.

Vectors live in benchmark/vectors.json; each expected_decision is derived
by hand from the deterministic policy (any critical finding -> BLOCK,
else score >= 20 -> WARN, else ALLOW_WITH_CAUTION), not copied from
program output. Rows never echo vector input, so secret-shaped dummy
vectors stay out of the report.

Usage:
    python3 benchmark.py              # one run, JSON {passed,total,rows}
    python3 benchmark.py --pass-k 3   # Pass^k: k identical all-pass runs

Exit code is 1 when any vector fails (or runs are unstable), else 0.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qovenant_agent import analyze
from qovenant_frontier import analyze_guarded
from qovenant_guard import run as guard_run

VECTORS_PATH = Path(__file__).resolve().parent / "benchmark" / "vectors.json"


def load_vectors(path: Path = VECTORS_PATH) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def run_vector(vector: dict) -> str:
    """Return the decision for one vector, dispatching on its kind."""
    kind, inp = vector["kind"], vector["input"]
    if kind == "calldata":
        return analyze(inp["calldata"],
                       target_verified=inp.get("target_verified", False),
                       known=inp.get("known")).decision
    if kind == "guard":
        return guard_run(text=inp.get("text", ""),
                         url=inp.get("url", ""),
                         recipient=inp.get("recipient", ""),
                         known=inp.get("known"),
                         approval=inp.get("approval", False),
                         unlimited=inp.get("unlimited", False),
                         spender_verified=inp.get(
                             "spender_verified", False)).policy
    if kind == "guarded":
        return analyze_guarded(
            inp["calldata"],
            target_verified=inp.get("target_verified", False),
            known=inp.get("known"))["decision"]
    raise ValueError(f"unknown vector kind: {kind!r}")


def run_benchmark(vectors: list[dict] | None = None) -> dict:
    if vectors is None:
        vectors = load_vectors()
    rows = []
    for vector in vectors:
        got = run_vector(vector)
        rows.append({"id": vector["id"], "kind": vector["kind"],
                     "expected": vector["expected_decision"], "got": got,
                     "pass": got == vector["expected_decision"]})
    return {"passed": sum(r["pass"] for r in rows),
            "total": len(rows), "rows": rows}


def run_pass_k(k: int, vectors: list[dict] | None = None) -> dict:
    """Pass^k: the whole benchmark must pass identically k times in a row."""
    if k < 1:
        raise ValueError("k must be >= 1")
    if vectors is None:
        vectors = load_vectors()
    runs = [run_benchmark(vectors) for _ in range(k)]
    signatures = [json.dumps(r["rows"], sort_keys=True) for r in runs]
    stable = len(set(signatures)) == 1
    result = dict(runs[0])
    result.update({"k": k, "stable": stable,
                   "pass_k": stable
                   and all(r["passed"] == r["total"] for r in runs)})
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Qovenant Guard 50-case benchmark (offline)")
    ap.add_argument("--pass-k", type=int, default=None, metavar="N",
                    help="run the benchmark N times; require identical, "
                         "all-pass results (Pass^k stability)")
    args = ap.parse_args(argv)
    if args.pass_k is not None and args.pass_k < 1:
        ap.error("--pass-k must be >= 1")
    result = (run_pass_k(args.pass_k) if args.pass_k is not None
              else run_benchmark())
    print(json.dumps(result, indent=2))
    ok = result["passed"] == result["total"] and result.get("pass_k", True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
