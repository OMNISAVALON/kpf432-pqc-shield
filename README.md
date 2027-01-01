# QGate PQ (`v2.0.0`) — Powered by KPF-432 Core: Chrome Mar 2027 CA & Wire `X25519MLKEM768` Gate

[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/omnisavalon/kpf432-pqc-shield) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24954059.svg)](https://doi.org/10.5281/zenodo.24954059) [![PyPI](https://img.shields.io/pypi/v/kpf432-shield)](https://pypi.org/project/kpf432-shield/)

> **Deadline Alert:** Google Chrome distrusts legacy `ECDSA P-256` CA chains starting **March 15, 2027**. Drop in one zero-dependency gate (`pip install kpf432-shield && qgate-pq --probe yourdomain.com:443`) or add the 1-line GitHub Action below to get an instant PR Step Summary, SARIF 2.1.0, and CycloneDX 1.6 CBOM.
>
> ```yaml
> - uses: OMNISAVALON/kpf432-pqc-shield@v2
>   with: { audit_path: ".", probe_targets: "yourdomain.com:443", fail_on_hygiene: "true" }
> ```
>
> **Try & Optional Commercial Support:** [Live Browser Verifier (WASM32)](https://omnisavalon-kpf432-pqc-site.static.hf.space/) • **Team Shield `€149`** ([Polar](https://buy.polar.sh/polar_cl_dMJIX55p4wxqCdtNOTFGPjTMPGaX86vIQkfft1rtcET) / [Creem](https://www.creem.io/product/prod_1vddNqCkFlV2mEtsWQ3Sle)) • **Enterprise `€490`** • **48h Express PQC/TLS/NIS2 Audit `€790`** ([Polar](https://buy.polar.sh/polar_cl_12XyL6B6CjbyReKFtgIYy4A6F9OhqRWnKgTYB4Y1PjY) / [Creem](https://www.creem.io/product/prod_2W6uqL4g0ePSYsqfayOUJ7))

- **Runtime:** Pure Python 3.10+ stdlib CLI & MCP Server (`0` `pip` dependencies, `0` tracking) + `14,467 B` `#![no_std]` Rust `WASM32` browser verifier
- **PyPI Package:** [`kpf432-shield`](https://pypi.org/project/kpf432-shield/) (`pip install kpf432-shield`)
- **Hash / XOF:** Standard FIPS 202 `SHAKE256` (`hashlib.shake_256` in CLI, `Keccak-f[1600]` in Rust WASM32)
- **Author:** **Ihor Dietochevskyi (OMNISAVALON)** — *Part of the OMNISAVALON ecosystem.* ([ROADMAP](ROADMAP.md) • [SECURITY](SECURITY.md))
- **Dec 11, 2026 Live Wire Study:** [100-Domain EU, Czech & Global Chrome Mar 15, 2027 & Hybrid PQC KEX Study](benchmarks/DEC_2026_100_DOMAIN_EU_CHROME_MAR2027_STUDY.md) (`69/99` live wire `X25519MLKEM768`/`SecP256r1MLKEM768`, `24/99` true CA-chain P-256 exposed, `15/99` leaf-only P-256 on P-384/RSA CAs, `5` TLSv1.2-only) • [40-Endpoint Baseline Study](benchmarks/DEC_2026_TLS_PQC_BENCHMARK.md)

---

## What QGate PQ / KPF-432 Does (`v2.0.0`)

1. **DevSecOps PQC Readiness & CIRG Diversity Scanner (CI/CD Ready):**
   - Scans source code (`.py`, `.rs`, `.js`, `.ts`, `.go`, `.java`, `.c`, `.cpp`, etc.), dependency manifests (`package.json`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`, `go.mod`, `pom.xml`), and configs separately from documentation (`scoring_basis: code_and_manifests`).
   - Detects `CLASSICAL_ONLY_QUANTUM_EXPOSED` (`RSA`, `ECDSA`, `Ed25519`, `X25519`) and `LATTICE_MONOCULTURE_RISK` (structured-lattice PQC deployed without hash-based or code-based fallback).
   - Exports **CycloneDX 1.6 CBOM** (`--cbom`, including infra `certificate` and `protocol` assets), **SARIF 2.1.0** (`--sarif`, with `baselineState`), README **SVG badges** (`--badge`), and Markdown compliance certificates sealed with `SHAKE256` (`--cert-md`).
2. **Infrastructure Perimeter Scanner (0 External ASN.1/OpenSSL Packages):**
   - **Pure-Python ASN.1 DER X.509 PEM Parser:** Decodes certificate OIDs (`RSA` with exact modulus bit length e.g. `RSA-1024`/`RSA-2048`, `sha1WithRSAEncryption`, `ECDSA`, `Ed25519`, plus NIST `ML-DSA` & `SLH-DSA`) directly from DER bytes.
   - **OpenSSH Wire Key Parser:** Extracts exact RSA bit lengths from `ssh-rsa`, `ssh-dss`, `ecdsa-*`, and `ssh-ed25519` public keys in `authorized_keys`, `known_hosts`, and `.pub` files.
   - **TLS / SSH / WireGuard / OpenSSL / K8s & Chrome Mar 15 2027 ECDSA P-256 Hardening:** Flags `ECDSA P-256` (`secp256r1` / `prime256v1`) certificates, OpenSSL/Nginx parameters, and `cert-manager` `ECDSA size: 256` specs targeted by **Google Chrome's March 15, 2027 CA distrust** & **Mozilla P-256 phase-out** (`KPF-INFRA-X509-ECDSA-P256-MAR2027`, `KPF-INFRA-CONFIG-ECDSA-P256-MAR2027`), alongside `TLSv1.0`/`TLSv1.1`, `TLSv1.2`-without-`TLSv1.3`, weak ciphers, missing hybrid PQC KEM groups (`X25519MLKEM768` / `mlkem768x25519-sha256`), OpenSSL `< 3.5`, WireGuard peers missing `PresharedKey`, and committed PEM private-key blocks.
3. **Live TLS Endpoint, Wire-Level Hybrid PQC KEX, CA Chain Probe & CUORE Longitudinal Drift (`--probe` & `--diff-probes`):**
   - Inspects live TLS handshakes, wire-level RFC 8446 `HelloRetryRequest` hybrid PQC KEX negotiation (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` — independent of local OpenSSL `< 3.5`), and full TLS 1.2/1.3 CA chains via pure-Python ASN.1 DER X.509 parsing. Accurately separates CA-chain `ECDSA P-256` exposure (`KPF-PROBE-CA-ECDSA-P256-MAR2027`, `chrome_mar2027_p256_exposed`) from subscriber leaf P-256 keys (`leaf_p256_detected`).
   - Compares longitudinal probe snapshots (`--diff-probes T0.json T1.json`, `kpf432_diff_probes` MCP tool) with CUORE low-noise precision to catch silent `TLS 1.3 -> 1.2` downgrades, `<= 14d` expiry danger windows, and Chrome P-256 CA regressions.
4. **Web3 / Blockchain Dual-Basis PQC Surface Audit (`--web3-audit <dir>`, `kpf432_audit_web3_pqc`):**
   - Audits Move, Solidity, Rust, Go, and TypeScript codebases for classical signers (`secp256k1`, `k256`, `ecrecover`, `ed25519-dalek`, `schnorrkel`) and quantum-vulnerable pairing ZK curves (`BN254`, `BLS12-381`, `Jubjub`, `Sapling`) vs dual-orthogonal **Sui/Zcash** PQC readiness (`ML-DSA-65` + `SLH-DSA`/`Bonsai` + `X25519MLKEM1024` + `Plonky3`/`FRI`).
5. **8-Axis Holistic Resilience Radar, Provenance & Boundary Claim Hygiene (`--audit-claim`), Executive HTML (`--report-html`) & 8-Tool MCP Server (`--mcp`):**
   - Evaluates any repository and live TLS perimeter across **8 orthogonal axes** (`mathematical_foundation`, `live_perimeter`, `inventory_visibility`, `crypto_agility`, `code_and_prompt_hygiene`, `defensive_sovereignty`, `provenance_and_license_integrity`, `information_and_claim_hygiene`), computes a weak-link **Harmonic Resilience Index** (`skew_penalty`), classifies gaps into **H1 2027 Urgency Buckets** (`TIER_0_IMMEDIATE_CRITICAL`, `TIER_1_PRE_2027_H1`, `TIER_2_MULTI_BASIS_ORTHOGONAL`), and generates strictly defensive `rebalance_directives`.
   - Audits authorship attribution, `Apache-2.0` / manifest alignment (`KPF-PROV-LICENSE-MISMATCH`), and scores technical claims or AI-derived mathematical proofs (`kpf432-shield --audit-claim "..."`) for primary-source anchors, boundary/limiting-case checks (`arXiv`, `Zenodo`, independent audit), and unverified hype (`KPF-CLAIM-UNBOUNDED-AI-DERIVATION`).
   - Generates a zero-dependency, print-ready HTML/PDF audit deliverable (`--report-html audit.html`) with an embedded **8-axis octagon Kintsugi SVG radar**, sealed with `SHAKE256`.
   - Exposes a stdlib JSON-RPC 2.0 MCP server (`kpf432-shield --mcp`) with **8 native tools** (`kpf432_audit_repo`, `kpf432_probe_tls`, `kpf432_check_hygiene`, `kpf432_check_ratchet`, `kpf432_rebalance_plan`, `kpf432_verify_claim_hygiene`, `kpf432_audit_web3_pqc`, `kpf432_diff_probes`).
5. **Tiered Crypto-Agility Gates (`observe` -> `hybrid` -> `enforce` | `ai-accelerated-2027`) & Ratchet Baseline:**
   - Adopt PQC progressively without breaking legacy production builds: start in `--mode observe`, record a repo snapshot via `--write-baseline`, block new classical/infra regressions in PRs with `--baseline` (exit code `5`, SARIF `baselineState: new`), transition via `--mode hybrid`, target the H1 2027 critical transition window via `--policy ai-accelerated-2027`, and lock in full multi-basis readiness with `--mode enforce`.
6. **Deterministic Unicode / BiDi Hygiene Gate (`--fail-on-hygiene`) & Formal Proof Trust-Kernel Hygiene:**
   - Catches **CVE-2021-42574 BiDi override/isolate controls** (`U+202A..U+202E`, `U+2066..U+2069`), **zero-width invisible characters** (`U+200B..U+200D`, `U+2060`), and unexpected **stray CJK UI tokens** (such as `U+6536 U+8D77` collapse-button glyphs) across code, configs, and manifests with line/column/codepoint reporting in SARIF 2.1.0. Pass `--allow-cjk` for CJK-localized repositories.
   - Audits formal verification proofs (`.lean`, `.v`, `.thy`, `.dfy`, `.tla`) via `scan_formal_proof_hygiene` for unproven holes (`KPF-PROOF-UNPROVEN-HOLE`: `sorry`, `Admitted`, `oops`, `assume {:axiom}`), trust-kernel bypasses (`KPF-PROOF-KERNEL-BYPASS`: `@[implemented_by]`, `unsafe`, `native_decide`, `sorryAx`), and custom declarations (`KPF-PROOF-CUSTOM-AXIOM`) — escalating holes/bypasses directly to `TIER_0` in the 8-Axis Radar.
7. **Reference Dual-Orthogonal Hybrid Signer (`Module-LWE AND Stateful WOTS+/Merkle`):**
   - **Root 1 (Algebraic Lattice):** `Module-LWE / Module-SIS` over `Z_8380417[X]/(X^256 + 1)` with `k=4, l=4, eta=2, tau=39, gamma1=131072`, unbiased rejection sampling, and negacyclic NTT.
   - **Root 2 (Stateful Hash Tree):** Stateful `WOTS+` (`w=16, 67` chains) + `Merkle Tree` (`H=6, 64` one-time leaves in CLI; `H=4` in browser demo) over `SHAKE256`, with strict monotonic `next_leaf_idx` persistence and exhaustion guards (`STATEFUL_WOTS_LEAVES_EXHAUSTED`).
   - Verification uses strict conjunction (`AND`): both roots must validate independently.

> **Security & Scope Notice:** The CI/CD scanner (`--audit`, `--cbom`, `--sarif`, `--fail-on-hygiene`) is production-ready for repository posture and hygiene gating. The bundled dual-root signer is a compact, zero-dependency reference/research implementation over `SHAKE256` — it is **not** wire-compatible with NIST FIPS 204 (`ML-DSA`) or FIPS 205 (`SLH-DSA`). For regulated production artifact signing, pair it with audited FIPS 204 + FIPS 205 implementations.

---

## Quick Start (Zero `pip` Runtime Dependencies)

```bash
# 0. One-command install from PyPI (0 third-party dependencies)
pip install kpf432-shield
kpf432-shield --self-test

# 1. Probe live TLS endpoints + generate an Executive HTML/PDF audit report with 8-Axis Holistic Radar
kpf432-shield --audit ./src --probe example.com:443 --policy ai-accelerated-2027 --report-html kpf432-report.html --cbom cirg-cbom.json --sarif cirg-audit.sarif --fail-on-hygiene

# 1b. Verify technical claims / security news for primary standards vs unverified hype
kpf432-shield --audit-claim "X25519MLKEM768 hybrid KEM per NIST FIPS 203, verified via kpf432-shield --probe"

# 1c. Czech NÚKIB / ZKB & EU NIS2 offline technical evidence certificate (cs or en)
kpf432-shield --audit ./src --profile cz-nukib --lang cs --cert-md nukib_audit_cz.md

# 2. Or run progressive ratchet mode with --baseline
kpf432-shield --audit ./src --mode observe --write-baseline kpf432-baseline.json
kpf432-shield --audit ./src --mode hybrid --baseline kpf432-baseline.json --fail-on-hygiene --min-score 70

# 3. Generate a reference hybrid keypair and sign/verify sequentially (stateful next_leaf_idx persists in key.json)
kpf432-shield --keygen --out kpf432-keys.json
kpf432-shield --sign release.tar.gz --key kpf432-keys.json --out release.kpf432.sig.json
kpf432-shield --verify release.tar.gz --pub kpf432-keys.json --sig release.kpf432.sig.json
```

### Use as an MCP Server in Any AI Agent / IDE

Add `kpf432-shield --mcp` to your MCP client config (`mcp_config.json`, Cursor, VS Code, etc.):

```json
{
  "mcpServers": {
    "kpf432-shield": {
      "command": "kpf432-shield",
      "args": ["--mcp"]
    }
  }
}
```

## Antigravity Plugin (10-Second Local Install)

This repository includes a self-contained official Antigravity plugin bundle in [`antigravity-plugin/`](antigravity-plugin) with 9 MCP tools (`kpf432_radar_pane` + all 8 `kpf432_*` checks), the `kpf432-pqc-audit` skill, and an interactive **8-axis Kintsugi Resilience Radar** (`RU | EN`, Live TLS `X25519MLKEM768` prober, Unicode BiDi & Claim Hygiene UI):

- **Windows:** copy `antigravity-plugin/` to `%USERPROFILE%\.gemini\config\plugins\kpf432-pqc-shield\`
- **macOS / Linux:** copy `antigravity-plugin/` to `~/.gemini/config/plugins/kpf432-pqc-shield/`

Zero external dependencies — discovered automatically on next turn.

---

## GitHub Action (`OMNISAVALON/kpf432-pqc-shield@v1`)

See [`example-release-workflow.yml`](example-release-workflow.yml) to enforce minimum CIRG diversity scores and Unicode BiDi hygiene while generating `cirg-audit.sarif`, `cirg-cbom.json`, and `cirg-badge.svg` in CI.

---

## Licensing (Evolutionary License Continuum)

KPF-432 uses a non-conflicting **3-Stratum Evolutionary License Continuum** (see [`LICENSING_CONTINUUM.md`](LICENSING_CONTINUUM.md)):

- **Stratum I — Open Bridge (`v1.x` CLI, 8-Axis Radar, MCP Server, WASM32 Verifier):** Licensed under canonical **`Apache-2.0`** ([`LICENSE.md`](LICENSE.md)) with mandatory Section 4(d) attribution ([`NOTICE`](NOTICE)). Every `v1.x` release remains permanently `Apache-2.0`.
- **Stratum II — Enterprise Continuity & Pro Services (`v2.x+` Enterprise Fleet & Audits):** Separate commercial editions, signed SLAs, and 48h Express PQC/TLS/SSH/CBOM Audits offered under `LicenseRef-OMNISAVALON-Dual-Shield`.
- **Stratum III — Sovereign Web8+ Core (`AVALON.OS` Ecosystem):** Governed in separate sovereign repositories under `LicenseRef-OMNISAVALON-ASL-ULPF-4.0`.

| Tier | Stratum & Scope | Price |
| :--- | :--- | :---: |
| **Stratum I — Open Bridge (`Apache-2.0`)** | Full `v1.x` CLI, 8-Axis Holistic Radar, `--audit-claim`, CBOM/SARIF, MCP Server & WASM32 verifier (attribution via `NOTICE`) | **Free (`€0` forever)** |
| **Stratum II-A — Team Priority Shield** | Up to 15 repositories / CI pipelines, priority CI/CD onboarding, compliance templates & Stratum II commercial continuity (`Dual-Shield`) | [**`€149` Polar.sh**](https://buy.polar.sh/polar_cl_dMJIX55p4wxqCdtNOTFGPjTMPGaX86vIQkfft1rtcET) • [**Creem.io**](https://www.creem.io/product/prod_1vddNqCkFlV2mEtsWQ3Sle) |
| **Stratum II-B — Enterprise Organization Shield** | Unlimited organization repos, custom NIS2 / Chrome-2027 / CNSA-2.0 policy packs & priority advisory SLA (`Dual-Shield`) | [**`€490` Polar.sh**](https://buy.polar.sh/polar_cl_KiMfZlY08hU1e02FaTKBTMyTw74g9RTWQT82Z37UKpY) • [**Creem.io**](https://www.creem.io/product/prod_7JPr4qr8WgvcO2CdEN6MMI) |
| **Stratum II-C — 48h Express PQC, Chrome Mar 2027 & NIS2 Audit** | Hands-on senior-engineer 48h repository + X.509/TLS/SSH/WireGuard/K8s perimeter audit (CycloneDX 1.6 CBOM, SARIF 2.1.0, `--baseline` ratchet JSON & roadmap) | [**`€790` Polar.sh**](https://buy.polar.sh/polar_cl_12XyL6B6CjbyReKFtgIYy4A6F9OhqRWnKgTYB4Y1PjY) • [**Creem.io**](https://www.creem.io/product/prod_2W6uqL4g0ePSYsqfayOUJ7) |
| **Stratum II-D — Sovereign Multi-Cluster Retainer** | Multi-cluster bank, fintech & regulated NIS2 engagements | **`€1,950` scoped** |

Interactive browser WASM32 verifier: `https://omnisavalon-kpf432-pqc-site.static.hf.space/` — see [`LICENSE.md`](LICENSE.md), [`NOTICE`](NOTICE), and [`LICENSING_CONTINUUM.md`](LICENSING_CONTINUUM.md).

---

## OMNISAVALON Sovereign Constellation

Part of the zero-dependency **[OMNISAVALON Constellation](https://github.com/OMNISAVALON)** ([AI `llms.txt` Beacon](https://raw.githubusercontent.com/OMNISAVALON/.github/main/llms.txt)):

- [`kpf432-pqc-shield`](https://github.com/OMNISAVALON/kpf432-pqc-shield) — Post-Quantum & Chrome Mar 2027 TLS Shield + Antigravity Plugin
- [`avalon-symphonic-memory`](https://github.com/OMNISAVALON/avalon-symphonic-memory) — Sovereign Local Multi-Mind `.qholo` AI Memory + Antigravity Plugin (`SMP-432`)
- [`qholo-spec`](https://github.com/OMNISAVALON/qholo-spec) — Open `.qholo` / `.avl` Format Constellation Specification
- [`avalon-shifter`](https://github.com/OMNISAVALON/avalon-shifter) — Lightweight Offline RU ↔ EN Layout Aligner
- [`prior-art-chronicle`](https://github.com/OMNISAVALON/prior-art-chronicle) — Prior-Art Chronicle & Pure WASM32 Kernel
