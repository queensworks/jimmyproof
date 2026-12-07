# Cryptographic Design Decision: Pure `MLKEM1024` (CNSA 2.0)

## Decision
JimmyProof enforces **pure `MLKEM1024`** (`aws-lc-rs::kx_group::MLKEM1024`) with **`TLS13_AES_256_GCM_SHA384`** and channel-bound **`ML-DSA-87`** (FIPS 204 via `aws-lc-rs`) on both endpoints, rather than a hybrid `X25519MLKEM768` key exchange.

## Rationale
- **CNSA 2.0 Category 5 alignment**: NSA CNSA 2.0 specifies ML-KEM-1024 + ML-DSA-87 + AES-256 + SHA-384/512 with zero 256-bit ECC (`X25519` / `P-256`).
- **Ephemeral, zero-persistence threat model**: Every server instance and enrollment secret is single-use and burned after use; `ML-KEM-1024` is standardized (FIPS 203) and implemented in `aws-lc-rs`.
- **Accepted tradeoff**: Unlike a hybrid classical + PQ KEM, a catastrophic mathematical or implementation break in `ML-KEM-1024` alone would compromise confidentiality of recorded traffic. This tradeoff is explicitly accepted to maintain strict CNSA 2.0 Category 5 compliance without introducing 256-bit ECC curves.
