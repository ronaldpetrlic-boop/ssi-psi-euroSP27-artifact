# Artifact evaluation notes

## Minimal check

```bash
python -m unittest discover -s tests -v
```

No wallet, DID service, or network peer is required for these tests.

## Performance evaluation

```bash
python benchmarks/benchmark_psi.py
```

The benchmark covers the PSI cryptographic core and post-match disclosure-digest work. It intentionally excludes wallet API latency, peer discovery, DID resolution, DIDComm encryption, holder binding, and client attestation because those components are either environment-dependent or not implemented in the research prototype.

## Fixed cryptographic profile

- Suite: `P256_XMD:SHA-256_SSWU_RO_`
- Domain separation tag: `SSI-PSI-v1-P256_XMD:SHA-256_SSWU_RO_`
- Runtime prime/modulus generation: **not used**
- Per-session secret: fresh scalar generated with Python `secrets`
- Point encoding: 33-byte compressed P-256
- Incoming points: validated before scalar multiplication

## Platform note

The scalar-multiplication implementation uses OpenSSL when `libcrypto` can be discovered through the operating system. If it cannot be discovered, a functionally equivalent pure-Python Jacobian implementation is selected automatically. This keeps the correctness tests portable on Windows while preserving the accelerated backend used for the paper measurements on the benchmark platform.
