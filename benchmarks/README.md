# SSI-PSI paper benchmark

This benchmark measures the PSI core exactly as instantiated for the revised paper:

- fixed RFC 9380 suite `P256_XMD:SHA-256_SSWU_RO_`;
- no runtime DH-modulus/prime generation;
- RFC 9380 hash-to-curve with project-specific domain separation;
- fresh cryptographically secure scalar per peer/session;
- P-256 scalar multiplication backed by the system OpenSSL library when available, with a portable pure-Python fallback for correctness testing;
- compressed P-256 points on the wire;
- intersection after commutative re-exponentiation;
- post-match SHA-256 disclosure-digest work measured separately.

The script runs an RFC 9380 test-vector self-check before benchmarking.

## Run

From the repository root:

```bash
python3 -m unittest discover -s tests
python3 benchmarks/benchmark_psi.py
```

Custom run:

```bash
python3 benchmarks/benchmark_psi.py \
  --sizes 8,16,32,64,128 \
  --rates 0,0.5,1 \
  --repetitions 15
```

Outputs are written to `benchmarks/results/`:

- `runs.csv`: individual runs;
- `summary.csv`: median, mean, and p95 by set size / overlap rate;
- `environment.json`: software/platform metadata.

## Interpretation

`total_ms` is the local computational cost of the paper-compliant PSI core. It is **not** a WAN end-to-end latency measurement and does not include DIDComm packing/encryption, transport latency, wallet UI, or issuer/network access.

`raw_wire_bytes_bidir` counts only compressed P-256 PSI points (33 bytes each). DIDComm/JSON/credential-container overhead is intentionally reported separately rather than silently folded into this value.


The checked-in paper measurements were produced with the OpenSSL backend. If the pure-Python fallback is selected on a platform such as Windows, correctness is unchanged but timings will be slower and should not be compared directly with the checked-in paper measurements.
