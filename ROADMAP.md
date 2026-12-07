# KPF-432 Roadmap: Progressive Cryptographic Integrity

**Part of the OMNISAVALON engineering ecosystem.**

`KPF-432` evolves along one cohesive engineering direction: helping teams move safely from fragmented classical cryptography toward verifiable, end-to-end post-quantum integrity without breaking existing production systems.

## SemVer Evolution

| Version | Focus | Status |
| :--- | :--- | :---: |
| **`v1.1.0`** | Dual-orthogonal signer (`Module-LWE AND Stateful WOTS+/Merkle` over FIPS 202 `SHAKE256`), `14,467 B` `#![no_std]` Rust `WASM32` verifier, repository CIRG diversity scanner, CycloneDX 1.6 CBOM, SARIF 2.1.0, CVE-2021-42574 BiDi hygiene gate. | Released (`v1.1.0` tag) |
| **`v1.2.0`** | Infrastructure perimeter scanner (pure-Python ASN.1 DER X.509 parser with exact RSA bit-length & NIST `ML-DSA`/`SLH-DSA` OIDs, OpenSSH wire parser, TLS/Nginx/HAProxy/SSH/Kubernetes `cert-manager`/Dockerfile checks), tiered policy gates (`observe -> hybrid -> enforce`), progressive `--baseline` ratchet with SARIF `baselineState`, and `pyproject.toml` packaging. | Released (`v1.2.0` / `@v1`) |
| **`v1.3.0`** | Live TLS endpoint probe (`--probe host:443` with CDN-vs-origin attribution & DER cert inspection), WireGuard PSK & OpenSSL `< 3.5` perimeter rules, self-contained Executive HTML/PDF audit report (`--report-html`), and built-in stdlib MCP server (`--mcp`) for AI coding agents. | Released (`v1.3.0` / `@v1`) |
| **`v1.4.0`** | 6-Axis Holistic Resilience Radar (`harmonic_resilience_index` + anti-skew `rebalance_directives`), accelerated `--policy ai-accelerated-2027` (H1 2027 transition window), embedded 6-axis Kintsugi SVG radar in `--report-html`, and 5th built-in MCP tool (`kpf432_rebalance_plan`). | Released (`v1.4.0` / `@v1`) |
| **`v1.5.0`** | **8-Axis Holistic Resilience Radar** adding `provenance_and_license_integrity` (manifest vs license mismatch detection, attribution & `NOTICE` anchors) and `information_and_claim_hygiene` (`--audit-claim` CLI gate + 6th MCP tool `kpf432_verify_claim_hygiene`), octagon SVG radar in `--report-html`, and the 3-Stratum **Evolutionary License Continuum** (`Apache-2.0` Stratum I Open Bridge + `NOTICE`). | Released (`v1.5.0` / `@v1`) |
| **`v1.5.1`** | **Defensive Hardening & Security Policy:** constant-time `hmac.compare_digest` verification, verifier anti-malleability & bool-leaf type guards, bounded ASN.1 DER/OID/PEM DoS protection, `4 MiB` MCP stdio framing cap, formal [`SECURITY.md`](SECURITY.md) threat model, and deterministic fuzz/adversarial test suite. | Released (`v1.5.1` / `@v1`) |
| **`v1.6.0`** | **Google Chrome March 15, 2027 & Mozilla `ECDSA P-256` Detector + Formal Proof Trust-Kernel Hygiene Gate:** Flags `ECDSA P-256` (`secp256r1` / `prime256v1`) leaf & CA certificates in DER PEMs and live TLS `--probe` chains (`KPF-INFRA-X509-ECDSA-P256-MAR2027`, `KPF-PROBE-CERT-ECDSA-P256-MAR2027`, `KPF-PROBE-CA-ECDSA-P256-MAR2027`), flags OpenSSL/Nginx/`cert-manager` P-256 configs (`KPF-INFRA-CONFIG-ECDSA-P256-MAR2027`), adds `scan_formal_proof_hygiene` for `.lean`/`.v`/`.thy`/`.dfy`/`.tla` proofs (`KPF-PROOF-UNPROVEN-HOLE`, `KPF-PROOF-KERNEL-BYPASS`, `KPF-PROOF-CUSTOM-AXIOM`), and escalates both in `--policy ai-accelerated-2027` & `TIER_0` Radar. | Ready (`v1.6.0` / `@v1`) |
| **`v2.0.0`** | End-to-end signed build & policy attestations (SLSA-compatible provenance bundles binding source hygiene, CBOM, and perimeter state across CI/CD). | Planned |

## Backward Compatibility Promise

- All historical release tags (`v1.0.0`, `v1.1.0`, `v1.2.0`, ...) remain immutable on GitHub.
- The rolling `@v1` GitHub Action tag only receives backward-compatible `v1.x` upgrades where existing CLI flags and Action outputs continue working without breaking changes.
