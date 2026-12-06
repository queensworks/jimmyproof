# JimmyProof — Ephemeral Post-Quantum Sealed VPN

> **Status: Experimental / Pre-Audit.** See [SECURITY.md](SECURITY.md) for current scope and disclosure policy.

JimmyProof is an ephemeral, zero-SSH, post-quantum personal VPN for **DigitalOcean** and **Apple Silicon macOS**, built around a single **Lean 4** policy source of truth (`spec/`) that compiles coupled artifacts for Linux `nftables`, `cloud-init`, Rust (`rust/src/verified_core.rs`), and Swift (`macos/Sources/JimmyProofCore/VerifiedSpec.swift`), paired with **Kani** MIR verification on Rust.

## Cryptography & Architecture
- **Transport**: Minimal Rust QUIC Datagram tunnel on **UDP/443 only** (ALPN `jimmyproof/1`, zero open TCP ports, zero SSH daemon).
- **Key Exchange & AEAD**: Pure **`MLKEM1024`** (`aws-lc-rs`) + **`TLS13_AES_256_GCM_SHA384`** enforced on both endpoints; zero 256-bit elliptic curves.
- **Mutual Authentication**: Pinned P-384 outer mTLS (SHA-512) + channel-bound **ML-DSA-87** (FIPS 204 via `aws-lc-rs`) over a compact binary control stream.
- **Ephemeral Per-Deployment Identity**: Every spin-up auto-mints a fresh P-384 + ML-DSA-87 identity in RAM (never touching plaintext disk), stores client credentials in macOS Data Protection Keychain, and revokes them on Burn Box.
- **macOS Client**: Native SwiftUI `MenuBarExtra` + Apple `NEPacketTunnelProvider` System Extension with Quad9 DNS-over-TLS (`9.9.9.9`, `dns.quad9.net`), IPv6 sinkhole, and `includeAllNetworks = true`.

## Formal Guarantees & Explicit Scope (17 Lean 4 Theorems + 5 Kani MIR Harnesses)
- **Lean 4 (`cd spec && lake build`, `-DwarningAsError=true`, zero `sorry`)**:
  - `Spec/Net.lean` (4): Quad9 `9.9.9.9` is public, `tcpMssClamp + 40 = maxTunnelMtu` (`1152`), valid peer IPs (`10.66.0.2..=254`) never collide with server IP (`10.66.0.1`), and all policy CIDRs use supported prefix widths.
  - `Spec/Firewall.lean` (10): On the modeled IPv4 `input`/`forward` chains, new non-loopback ingress accepts only `eth0` UDP/443 (dropping all new TCP/SSH and `tun0` input), drops tunnel egress to forbidden CIDRs (including `169.254.169.254` IMDS) and `tun0 -> tun0` hairpinning, and accepts valid public egress and established return traffic.
  - `Spec/Cloud.lean` (3): Safe HTTPS URLs forbid `'`, `\n`, `$`; SSH/TTY masking and `nftables` loading are scheduled in `bootcmd` before `writeFiles`/`sshdStart`/`runcmd`; rendered `cloud-init.yaml` enforces URL, 128-hex SHA-512, YAML block-scalar safety, and `< 64 KiB`.
- **Kani (`cd rust && cargo kani --lib`)**: Independent MIR verification of `is_forbidden_egress` across all $2^{32}$ IPv4 addresses, `is_valid_peer_ip` disjointness from `SERVER_VPN_IP`, panic-free `validate_client_egress`/`validate_server_downstream` up to `MAX_TUNNEL_MTU + 8`, outer mTLS scheme restriction (P-384/P-521 only), and FFI send argument bounds.
- **Assumptions & out-of-scope**: Lean models abstract `nftables` chains and `cloud-init` phases rather than the Linux kernel or Ubuntu runtime; outer DigitalOcean Cloud Firewall provides pre-boot defense-in-depth. Inner tunnel MTU is `1152` bytes (browsers fall back from HTTP/3 to HTTP/2 over TCP where needed). Protocol-level formal proofs (ProVerif/Tamarin) and live VM/macOS capture tests are tracked as post-first-boot milestones.

## Quick Start
```bash
# 1. Verify Lean 4 proofs & codegen parity
cd spec && lake build && .lake/build/bin/jimmyproofc check

# 2. Run Rust tests & Kani MIR verification
cd ../rust && cargo test --locked && cargo kani --lib

# 3. Build macOS XCFramework & Xcode project (requires Apple Developer Team for NE signing)
cd ../macos && ./build-xcframework.sh && xcodegen generate && open JimmyProof.xcodeproj
```
Use a custom-scoped DigitalOcean API token limited to Droplet, Firewall, Tag, and Account read/manage permissions.

## License
Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
