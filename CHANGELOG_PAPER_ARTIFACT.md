# Paper artifact update

Compared with the earlier public prototype, this artifact:

- removes runtime DH-prime/modulus generation from the active protocol path;
- instantiates PSI with RFC 9380 `P256_XMD:SHA-256_SSWU_RO_`;
- samples per-session scalars with a CSPRNG;
- validates and compresses P-256 points;
- binds the PSI encoding to a deterministic prototype profile;
- carries the suite identifier in protocol messages;
- adds correctness tests based on the RFC 9380 vector;
- adds reproducible performance benchmarks and checked-in result CSVs;
- documents the remaining implementation gaps explicitly.
