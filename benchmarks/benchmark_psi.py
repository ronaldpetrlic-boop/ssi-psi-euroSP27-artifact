#!/usr/bin/env python3
"""Reproducible SSI-PSI core benchmark for the paper-compliant profile."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import math
import statistics
import time
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ssi_psi_crypto import (
    SUITE_ID,
    hash_to_curve,
    random_scalar,
    scalar_mul,
    serialize_compressed,
    self_test,
    backend_name,
)


def canonical_claim(i: int, prefix: str) -> bytes:
    return (
        "schema=urn:example:ssi-psi:v1|path=/affiliation|value=" + prefix + str(i)
    ).encode()


def make_sets(n: int, match_rate: float):
    matches = round(n * match_rate)
    a, b = [], []
    for i in range(matches):
        c = canonical_claim(i, "common-")
        a.append(c)
        b.append(c)
    for i in range(matches, n):
        a.append(canonical_claim(i, "A-"))
        b.append(canonical_claim(i, "B-"))
    return a, b


def disclosure_digest_verification(claims: list[bytes]) -> None:
    # Models the SHA-256 disclosure-digest work used by the prototype.
    for claim in claims:
        hashlib.sha256(claim).digest()


def bench_once(n: int, match_rate: float) -> dict:
    a, b = make_sets(n, match_rate)
    ra, rb = random_scalar(), random_scalar()

    t0 = time.perf_counter_ns()
    ha = [hash_to_curve(x) for x in a]
    hb = [hash_to_curve(x) for x in b]
    t1 = time.perf_counter_ns()

    ya = [scalar_mul(p, ra) for p in ha]
    yb = [scalar_mul(p, rb) for p in hb]
    t2 = time.perf_counter_ns()

    kab = [scalar_mul(p, rb) for p in ya]
    kba = [scalar_mul(p, ra) for p in yb]
    t3 = time.perf_counter_ns()

    sa = {serialize_compressed(p) for p in kab}
    sb = {serialize_compressed(p) for p in kba}
    inter = sa & sb
    t4 = time.perf_counter_ns()

    disclosure_digest_verification(a[: len(inter)])
    t5 = time.perf_counter_ns()

    return {
        "n": n,
        "match_rate": match_rate,
        "matches": len(inter),
        "hash_to_curve_ms": (t1 - t0) / 1e6,
        "blind_ms": (t2 - t1) / 1e6,
        "reexp_ms": (t3 - t2) / 1e6,
        "intersection_ms": (t4 - t3) / 1e6,
        "disclosure_auth_ms": (t5 - t4) / 1e6,
        "total_ms": (t5 - t0) / 1e6,
        # Both peers send n blinded points and n re-exponentiated points.
        "raw_wire_bytes_bidir": 4 * n * 33,
    }


def percentile95(xs: list[float]) -> float:
    ordered = sorted(xs)
    return ordered[max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))]


def summarize(rows: list[dict]) -> dict:
    metric_keys = [
        "hash_to_curve_ms",
        "blind_ms",
        "reexp_ms",
        "intersection_ms",
        "disclosure_auth_ms",
        "total_ms",
    ]
    out = {
        "n": rows[0]["n"],
        "match_rate": rows[0]["match_rate"],
        "matches": rows[0]["matches"],
        "raw_wire_bytes_bidir": rows[0]["raw_wire_bytes_bidir"],
    }
    for key in metric_keys:
        xs = [r[key] for r in rows]
        out[f"{key}_median"] = statistics.median(xs)
        out[f"{key}_mean"] = statistics.mean(xs)
        out[f"{key}_p95"] = percentile95(xs)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", default="8,16,32,64,128")
    parser.add_argument("--rates", default="0,0.5,1")
    parser.add_argument("--repetitions", type=int, default=15)
    parser.add_argument("--out", default="benchmarks/results")
    args = parser.parse_args()

    sizes = [int(v) for v in args.sizes.split(",")]
    rates = [float(v) for v in args.rates.split(",")]
    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)

    self_test()
    for _ in range(2):
        bench_once(min(sizes), 0.5)

    all_rows, summaries = [], []
    for n in sizes:
        for rate in rates:
            rows = [bench_once(n, rate) for _ in range(args.repetitions)]
            all_rows.extend(rows)
            summary = summarize(rows)
            summaries.append(summary)
            print(
                f"n={n:3d} overlap={rate:>4.1f} "
                f"median={summary['total_ms_median']:.3f} ms "
                f"p95={summary['total_ms_p95']:.3f} ms"
            )

    with (outdir / "runs.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=all_rows[0].keys())
        writer.writeheader()
        writer.writerows(all_rows)

    with (outdir / "summary.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=summaries[0].keys())
        writer.writeheader()
        writer.writerows(summaries)

    env = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "machine": platform.machine(),
        "suite": SUITE_ID,
        "scalar_multiplication_backend": backend_name(),
        "repetitions": args.repetitions,
        "prime_generation": "not used",
        "notes": "RFC 9380 test vector is checked before every benchmark run.",
    }
    with (outdir / "environment.json").open("w") as f:
        json.dump(env, f, indent=2)


if __name__ == "__main__":
    main()
