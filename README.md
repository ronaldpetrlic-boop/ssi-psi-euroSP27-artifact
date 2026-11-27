# SSI-PSI Prototype

This repository contains the research prototype for **SSI-PSI**, a peer-to-peer protocol that combines SD-JWT verifiable credentials with private set intersection (PSI). Two peers can privately discover matching credential claims and subsequently authenticate candidate matches against issuer-signed SD-JWT disclosures.

The current PSI implementation follows the paper specification and uses the fixed RFC 9380 suite:

```text
P256_XMD:SHA-256_SSWU_RO_
```

The implementation therefore **does not generate or negotiate an ad-hoc Diffie-Hellman modulus**. Each protocol session samples a fresh cryptographically secure scalar and hashes canonical claim encodings to P-256 using RFC 9380.

## Implementation status

Implemented in this artifact:

- SD-JWT processing and issuer-signature verification
- peer discovery and message exchange
- DID resolution and plaintext DIDComm message wrapping
- deterministic claim canonicalization for the prototype profile
- RFC 9380 hash-to-curve for P-256
- fresh CSPRNG PSI session scalars
- point validation and compressed P-256 serialization
- commutative PSI blinding/re-exponentiation
- post-match SD-JWT disclosure authentication
- reproducible PSI-core benchmarks

Not fully implemented in the prototype:

- encrypted DIDComm packing
- SD-JWT holder/key-binding verification
- the optional client-attestation profile discussed in the paper
- a production credential-issuer deployment (the demo can self-issue credentials)

These limitations are intentional and are also stated in the paper.

## Quick artifact check

The cryptographic core is independent of the wallet setup and can be checked directly:

```bash
python -m unittest discover -s tests -v
```

Expected result: all tests pass, including the RFC 9380 P-256 test vector, serialization, invalid-point rejection, and commutative re-exponentiation.

The implementation uses OpenSSL through `libcrypto` when it is discoverable. On systems where it is not (notably some Windows/Python configurations), it automatically uses a pure-Python P-256 scalar-multiplication fallback. The fallback is functionally equivalent but slower.

## Reproducing the paper benchmark

Run:

```bash
python benchmarks/benchmark_psi.py
```

The benchmark uses set sizes 8, 16, 32, 64, and 128; overlap rates 0%, 50%, and 100%; two warm-up runs; and 15 measured repetitions per configuration. Results are written to:

```text
benchmarks/results/runs.csv
benchmarks/results/summary.csv
benchmarks/results/environment.json
```

The checked-in CSV files contain the measurements used for the paper. See `benchmarks/README.md` for details.

## Setup for the complete wallet prototype

- Python **3.11** is recommended. Newer versions can cause compatibility issues with `didcomm-python`.
- Two agent instances are intended to run on machines in the same IP network.
- Network ports configured in `host_config.json` must be reachable.
- The `bc_ip` value in `host_config.json` must be the broadcast address of the local network.
- A walt.id Community Stack instance must be installed and reachable by the agents.
- Start an agent with:

```bash
python main.py
```

Install the Python dependencies with:

```bash
python -m pip install -r requirements.txt
```

### walt.id Community Stack

The prototype was developed against the walt.id Community Stack. Follow the current walt.id deployment documentation. A typical Docker-based setup starts with:

```bash
git clone https://github.com/walt-id/waltid-identity.git
cd waltid-identity/docker-compose
docker compose up
```

## `host_config.json`

The configuration has the following structure:

```json
{
  "bc_ip": "<broadcast-ip-address, e.g. 192.168.2.255>",
  "bc_port": 65433,
  "port": 65432,
  "wallet_id": "<walt.id wallet ID>",
  "wallet_host_addr": "<wallet host, e.g. localhost>"
}
```

`wallet_utils.py` contains helper functions for querying a wallet ID and generating demo credentials.

## Wallet credentials and demo self-issuance

`WalletConnector` interfaces with the walt.id APIs. For the complete demo, wallet credentials are stored under `example-secrets/` (not included with real secrets in this repository).

`wallet_utils.py --selfissue` can create a self-issued SD-JWT for testing. This requires demo signing material and is **not** a production issuer architecture. Production deployments should keep issuer and holder key material separated and use appropriate key-management infrastructure.

## Protocol flow in the current implementation

### 1. Peer discovery and suite agreement

Peers discover one another through invitation/acknowledgement messages. The acknowledgement carries the fixed PSI suite identifier:

```json
{
  "type": "ack",
  "prio": 1234,
  "ip": "<sender-ip>",
  "port": 65432,
  "did": "<sender-did>",
  "psi_suite": "P256_XMD:SHA-256_SSWU_RO_"
}
```

A session is aborted if the peer announces a different suite. There is no `mod` message and no runtime prime generation.

### 2. Session key setup

Each peer samples a fresh scalar uniformly from the P-256 scalar field using Python's `secrets` module. The scalar never leaves the local agent.

### 3. Credential-container exchange

Peers exchange their SD-JWT presentation container. The prototype verifies the issuer signature before starting PSI. Holder/key-binding verification is not yet implemented because it depends on wallet support for the SD-JWT key-binding mechanism.

### 4. Canonicalization, hash-to-curve, and blinding

A selected decoded SD-JWT disclosure has the form:

```text
[salt, claim-name, claim-value]
```

The disclosure salt is excluded from the PSI input. The claim name and value are deterministically encoded together with the prototype profile identifier. The resulting bytes are mapped to P-256 with RFC 9380 `P256_XMD:SHA-256_SSWU_RO_` and multiplied by the peer's session scalar.

Blinded P-256 points are encoded using the standard 33-byte compressed representation and transmitted as base64url strings. The salt travels alongside the blinded point because it is later required to authenticate a matching SD-JWT disclosure.

### 5. Re-exponentiation

Upon receiving a blinded point, the peer:

1. decodes the base64url value,
2. validates that it is a valid compressed P-256 point,
3. multiplies it by its own session scalar, and
4. returns the compressed result.

Because scalar multiplication commutes, equal canonical claims produce equal doubly blinded points.

### 6. Intersection

After both sides have processed their selected disclosures, each peer compares the doubly blinded values. Equality identifies candidate matches without revealing non-matching claim values.

### 7. Output authentication

For each candidate match, the peer reconstructs the corresponding SD-JWT disclosure using the salt received from the other peer and checks that the disclosure digest occurs in the issuer-signed credential. A match is accepted only after this authentication step succeeds.

## Important security boundary

The base construction provides **output authenticity**, not cryptographic **input authenticity**. A malicious peer can still submit guessed PSI inputs that are not derived from its credential. The paper discusses this probing limitation, practical bounds on per-session guesses, and stronger optional mechanisms such as attestation or zero-knowledge input binding.

The privacy argument for the base PSI construction assumes semi-honest execution. The prototype should not be interpreted as a hardened production implementation.

## Main modules

- `peer_agent.py` - peer protocol state machine and integration of wallet, DIDComm, PSI, and output authentication
- `ssi_psi_crypto/rfc9380_p256.py` - RFC 9380 P-256 hash-to-curve, point validation, serialization, and scalar multiplication
- `ssi_psi_crypto/psi_core.py` - small reusable API for session keys, blinding, re-exponentiation, and matching
- `sdjwt_processor.py` - SD-JWT parsing and signature verification helpers
- `sdjwt_authentication.py` - post-match disclosure authentication
- `didcomm_helper.py` - DIDComm wrapping and DID resolution
- `communication_sockets.py` - UDP/TCP prototype transport
- `wallet_connector.py` - walt.id integration
- `benchmarks/benchmark_psi.py` - reproducible performance evaluation
- `tests/` - cryptographic correctness tests

## Artifact notes

The checked-in benchmark results correspond to the fixed RFC 9380/P-256 profile. Runtime prime generation is not used anywhere in the active PSI path. The previous experimental prime-generation helper has been removed from this artifact to avoid ambiguity about which implementation is evaluated.
