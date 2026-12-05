# KPF-432 Multi-Basis PQC Shield, Perimeter Auditor & Crypto-Agility (`v1.2.0`)

- **Runtime:** Pure Python 3.12 stdlib CLI (`0` `pip` dependencies, `0` network calls, `0` tracking) + `14,467 B` `#![no_std]` Rust `WASM32` browser verifier
- **Hash / XOF:** Standard FIPS 202 `SHAKE256` (`hashlib.shake_256` in CLI, `Keccak-f[1600]` in Rust WASM32)
- **Author:** **Ihor Dietochevskyi (OMNISAVALON)** — *Part of the OMNISAVALON engineering ecosystem.* ([ROADMAP](ROADMAP.md))

---

## What KPF-432 Does (`v1.2.0`)

1. **DevSecOps PQC Readiness & CIRG Diversity Scanner (CI/CD Ready):**
   - Scans source code (`.py`, `.rs`, `.js`, `.ts`, `.go`, `.java`, `.c`, `.cpp`, etc.), dependency manifests (`package.json`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`, `go.mod`, `pom.xml`), and configs separately from documentation (`scoring_basis: code_and_manifests`).
   - Detects `CLASSICAL_ONLY_QUANTUM_EXPOSED` (`RSA`, `ECDSA`, `Ed25519`, `X25519`) and `LATTICE_MONOCULTURE_RISK` (structured-lattice PQC deployed without hash-based or code-based fallback).
   - Exports **CycloneDX 1.6 CBOM** (`--cbom`, including infra `certificate` and `protocol` assets), **SARIF 2.1.0** (`--sarif`, with `baselineState`), README **SVG badges** (`--badge`), and Markdown compliance certificates sealed with `SHAKE256` (`--cert-md`).
2. **Infrastructure Perimeter Scanner (0 External ASN.1/OpenSSL Packages):**
   - **Pure-Python ASN.1 DER X.509 PEM Parser:** Decodes certificate OIDs (`RSA` with exact modulus bit length e.g. `RSA-1024`/`RSA-2048`, `sha1WithRSAEncryption`, `ECDSA`, `Ed25519`, plus NIST `ML-DSA` & `SLH-DSA`) directly from DER bytes.
   - **OpenSSH Wire Key Parser:** Extracts exact RSA bit lengths from `ssh-rsa`, `ssh-dss`, `ecdsa-*`, and `ssh-ed25519` public keys in `authorized_keys`, `known_hosts`, and `.pub` files.
   - **TLS / SSH / Container / Kubernetes Hardening:** Flags `TLSv1.0`/`TLSv1.1`, `TLSv1.2`-without-`TLSv1.3`, weak ciphers, missing hybrid PQC KEM groups (`X25519MLKEM768` / `mlkem768x25519-sha256`), `cert-manager` classical keys, `openssl genrsa` in `Dockerfiles`, and committed PEM private-key blocks.
3. **Tiered Crypto-Agility Gates (`observe` -> `hybrid` -> `enforce`) & Ratchet Baseline:**
   - Adopt PQC progressively without breaking legacy production builds: start in `--mode observe`, record a repo snapshot via `--write-baseline`, block new classical/infra regressions in PRs with `--baseline` (exit code `5`, SARIF `baselineState: new`), transition via `--mode hybrid`, and lock in full multi-basis readiness with `--mode enforce`.
4. **Deterministic Unicode / BiDi Hygiene Gate (`--fail-on-hygiene`):**
   - Catches **CVE-2021-42574 BiDi override/isolate controls** (`U+202A..U+202E`, `U+2066..U+2069`), **zero-width invisible characters** (`U+200B..U+200D`, `U+2060`), and unexpected **stray CJK UI tokens** (such as `U+6536 U+8D77` collapse-button glyphs) across code, configs, and manifests with line/column/codepoint reporting in SARIF 2.1.0. Pass `--allow-cjk` for CJK-localized repositories.
5. **Reference Dual-Orthogonal Hybrid Signer (`Module-LWE AND Stateful WOTS+/Merkle`):**
   - **Root 1 (Algebraic Lattice):** `Module-LWE / Module-SIS` over `Z_8380417[X]/(X^256 + 1)` with `k=4, l=4, eta=2, tau=39, gamma1=131072`, unbiased rejection sampling, and negacyclic NTT.
   - **Root 2 (Stateful Hash Tree):** Stateful `WOTS+` (`w=16, 67` chains) + `Merkle Tree` (`H=6, 64` one-time leaves in CLI; `H=4` in browser demo) over `SHAKE256`, with strict monotonic `next_leaf_idx` persistence and exhaustion guards (`STATEFUL_WOTS_LEAVES_EXHAUSTED`).
   - Verification uses strict conjunction (`AND`): both roots must validate independently.

> **Security & Scope Notice:** The CI/CD scanner (`--audit`, `--cbom`, `--sarif`, `--fail-on-hygiene`) is production-ready for repository posture and hygiene gating. The bundled dual-root signer is a compact, zero-dependency reference/research implementation over `SHAKE256` — it is **not** wire-compatible with NIST FIPS 204 (`ML-DSA`) or FIPS 205 (`SLH-DSA`). For regulated production artifact signing, pair it with audited FIPS 204 + FIPS 205 implementations.

---

## Quick Start (Zero `pip` Runtime Dependencies)

```bash
# 0. Optional one-command CLI install directly from GitHub release tag (PyPI package: kpf432-shield)
pip install git+https://github.com/OMNISAVALON/kpf432-pqc-shield.git@v1.2.0
kpf432-shield --self-test

# 1. Or run the single file directly with zero installation: Verify SHAKE256 KAT, dual-root sign/verify, ASN.1 DER X.509 & ratchet
python3 kpf432_shield.py --self-test

# 2. Audit repository + TLS/SSH/X.509 perimeter in progressive ratchet mode
python3 kpf432_shield.py --audit ./src --mode observe --write-baseline kpf432-baseline.json
python3 kpf432_shield.py --audit ./src \
  --mode hybrid \
  --baseline kpf432-baseline.json \
  --out cirg-report.json \
  --cbom cirg-cbom.json \
  --sarif cirg-audit.sarif \
  --badge cirg-badge.svg \
  --cert-md cirg-certificate.md \
  --fail-on-hygiene \
  --min-score 70

# 3. Generate a reference hybrid keypair and sign/verify sequentially (stateful next_leaf_idx persists in key.json)
python3 kpf432_shield.py --keygen --out kpf432-keys.json
python3 kpf432_shield.py --sign release.tar.gz --key kpf432-keys.json --out release.kpf432.sig.json
python3 kpf432_shield.py --verify release.tar.gz --pub kpf432-keys.json --sig release.kpf432.sig.json
```

---

## GitHub Action (`OMNISAVALON/kpf432-pqc-shield@v1`)

See [`example-release-workflow.yml`](example-release-workflow.yml) to enforce minimum CIRG diversity scores and Unicode BiDi hygiene while generating `cirg-audit.sarif`, `cirg-cbom.json`, and `cirg-badge.svg` in CI.

---

## Licensing (`ASL-ULPF` Dual-License)

| Tier | Scope | Price |
| :--- | :--- | :---: |
| **Open-Source Core** | Personal use, academic research, and OSI-approved Open-Source projects (`kpf432_shield.py` CLI + WASM32 verifier) | **Free (`€0`)** |
| **Team Commercial CI/CD License** | Proprietary commercial repositories, automated CI/CD SARIF/CBOM & perimeter ratchet gates | [**`€49` Polar.sh**](https://buy.polar.sh/polar_cl_dMJIX55p4wxqCdtNOTFGPjTMPGaX86vIQkfft1rtcET) • [**Creem.io**](https://www.creem.io/product/prod_1vddNqCkFlV2mEtsWQ3Sle) |
| **Enterprise Shield Pack** | Organization-wide CI/CD deployment across unlimited internal pipelines | [**`€99` Polar.sh**](https://buy.polar.sh/polar_cl_KiMfZlY08hU1e02FaTKBTMyTw74g9RTWQT82Z37UKpY) • [**Creem.io**](https://www.creem.io/product/prod_7JPr4qr8WgvcO2CdEN6MMI) |
| **Express PQC, TLS/SSH & CBOM Audit (NIS2 Ready)** | Full repository + X.509/TLS/SSH/K8s perimeter audit within 48h (CycloneDX 1.6 CBOM, SARIF 2.1.0, `--baseline` ratchet JSON, migration plan + Team license) | [**`€199` Polar.sh**](https://buy.polar.sh/polar_cl_12XyL6B6CjbyReKFtgIYy4A6F9OhqRWnKgTYB4Y1PjY) • [**Creem.io**](https://www.creem.io/product/prod_2W6uqL4g0ePSYsqfayOUJ7) |

Interactive browser WASM32 verifier: `https://omnisavalon-kpf432-pqc-site.static.hf.space/` — see `LICENSE.md` for full terms.
