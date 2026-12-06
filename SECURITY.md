# Security Policy

## Status: Experimental / Pre-Audit

JimmyProof is under active development and has **not** yet undergone an independent cryptographic audit, formal protocol proof (ProVerif/Tamarin), or live physical-interface leak capture across macOS sleep/wake and failure transitions. Do not rely on it for high-risk or life-safety traffic yet.

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/queensworks/jimmyproof/security/advisories/new) on this repository rather than opening a public issue.

Please include:
- A clear description of the vulnerability and affected component (`spec/`, `rust/`, `macos/`, or CI)
- Reproduction steps or a proof-of-concept
- Expected vs. observed security impact
