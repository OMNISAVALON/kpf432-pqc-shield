# KPF-432 Multi-Basis Hybrid PQC Shield (`kpf432_shield.py`)

> **Chrono-Passport:** Created `2026-12-02` • Zero Dependencies (`Python 3.12 stdlib`) • **432.0 Hz**  
> **Author:** **Ihor Dietochevskyi (Игорь Деточевский / Ігор Дєточевський • OMNISAVALON)**  
> **Protocol:** Dual-Orthogonal `Module-LWE / NTT (q=8380417)` **AND** Stateless `WOTS+ / Merkle (H=4)`

---

## Why KPF-432 Exists (CIRG Algorithm Diversity Call, Dec 2026)

Following formal quantum lattice research in Lean 4 on structured cyclotomic rings, the **Cryptography Incident Response Group (CIRG)** reinforced that practical parameters remain sound today, **while urging engineering teams to eliminate cryptographic monoculture now**.

**KPF-432** is a zero-dependency toolkit that protects artifacts and CI/CD pipelines from single-assumption failure:

1. **Root 1 (Algebraic Structured Lattice):** `Module-LWE / Module-SIS` over `Z_8380417[X]/(X^256 + 1)` with exact NTT multiplication.
2. **Root 2 (Zero-Lattice Hash Tree):** Stateless `WOTS+` (`w=16`, `67` chains) + Merkle Tree (`H=4`, `16` leaves) over `AGLS-432-Phi`.
3. **Strict Conjunction Policy (`AND`):** A hybrid signature validates **only** when both independent verifiers pass. Tampering with either root fails verification immediately.
4. **CIRG Diversity Scanner:** Audits repositories to detect `CLASSICAL_ONLY_QUANTUM_EXPOSED` (RSA/ECDSA/Ed25519) or `LATTICE_MONOCULTURE_RISK` and outputs a `0..100` readiness score.

---

## Quick Start (Zero `pip install`)

```bash
# 1. Verify dual-orthogonal sign/verify & tamper rejection
python3 kpf432_shield.py --self-test

# 2. Generate a hybrid Module-LWE + WOTS+/Merkle keypair
python3 kpf432_shield.py --keygen --out kpf432-keys.json

# 3. Sign & verify any release binary or manifest
python3 kpf432_shield.py --sign release.tar.gz --key kpf432-keys.json --out release.kpf432.sig.json
python3 kpf432_shield.py --verify release.tar.gz --pub kpf432-keys.json --sig release.kpf432.sig.json

# 4. Run a CIRG Algorithm Diversity Audit (+ SVG Badge & Compliance Certificate)
python3 kpf432_shield.py --audit ./src --out cirg-report.json --badge cirg-badge.svg --cert-md cirg-certificate.md

# 5. Commercial CI/CD Team License mode (Polar.sh / Creem.io key)
python3 kpf432_shield.py --audit ./src --license-key "$KPF432_LICENSE_KEY" --cert-md cirg-certificate.md
```

---

## GitHub Action (DevSecOps Pipeline)

Copy `example-release-workflow.yml` into `.github/workflows/pqc-shield.yml` (`uses: OMNISAVALON/kpf432-pqc-shield@v1`) to enforce minimum CIRG diversity scores, generate a live `cirg-badge.svg` + compliance certificate, and emit hybrid post-quantum release signatures automatically with zero external packages and zero tracking.

---

## Licensing & Commercial CI/CD Team Packs (`ASL-ULPF` Dual-License)

| Tier | Scope | Price |
| :--- | :--- | :---: |
| **Open-Source Core** | Personal use, academic research, and OSI-approved Open-Source projects (`kpf432_shield.py` CLI + interactive WASM32 verifier) | **Free (`€0`)** |
| **Team Commercial CI/CD License** | Proprietary commercial repositories, automated CI/CD release signing, and internal CIRG compliance reports (permissive lifetime team license) | [**`€49` Polar.sh**](https://buy.polar.sh/polar_cl_dMJIX55p4wxqCdtNOTFGPjTMPGaX86vIQkfft1rtcET) • [**Creem.io**](https://www.creem.io/product/prod_1vddNqCkFlV2mEtsWQ3Sle) |
| **Enterprise Shield Pack** | Organization-wide CI/CD deployment + priority custom format / compliance integration templates | [**`€99` Polar.sh**](https://buy.polar.sh/polar_cl_KiMfZlY08hU1e02FaTKBTMyTw74g9RTWQT82Z37UKpY) • [**Creem.io**](https://www.creem.io/product/prod_7JPr4qr8WgvcO2CdEN6MMI) |

> **Commercial Team Checkout & WASM32 Verifier:** Interactive browser verifier at `https://omnisavalon-kpf432-pqc-site.static.hf.space/` — instant license keys via Merchant of Record **Polar.sh** ([Team €49](https://buy.polar.sh/polar_cl_dMJIX55p4wxqCdtNOTFGPjTMPGaX86vIQkfft1rtcET) • [Enterprise €99](https://buy.polar.sh/polar_cl_KiMfZlY08hU1e02FaTKBTMyTw74g9RTWQT82Z37UKpY)) or EU MoR **Creem.io** ([Team €49](https://www.creem.io/product/prod_1vddNqCkFlV2mEtsWQ3Sle) • [Enterprise €99](https://www.creem.io/product/prod_7JPr4qr8WgvcO2CdEN6MMI)) — see `LICENSE.md`.

---

## Краткая версия на русском

**КПФ-432 («Крипто-Полифония 432»)** — автономный постквантовый щит без внешних библиотек:
- Соединяет два ортогональных корня (**решётка `Module-LWE / NTT` ∧ хеш-дерево `WOTS+ / Merkle`**) в единой гибридной подписи;
- Сканирует проекты на монокультуру решёток или устаревшие `RSA/ECDSA/Ed25519` и формирует индекс готовности CIRG (`0..100`);
- Бесплатен для личного, научного и Open-Source использования; коммерческий пакет для проприетарного CI/CD команд — по разовой лицензии **`€49` / `€99`** без подписок и скрытого сбора данных.
