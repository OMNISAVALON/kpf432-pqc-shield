# 100-Domain EU, Czech & Global Cloud TLS / Chrome March 15, 2027 PQC Readiness Study (Dec 9, 2026)

**Tool:** `kpf432-shield v1.6.0` (passive stdlib TLS handshake + pure-Python ASN.1 DER X.509 & CA chain inspection, zero invasive scanning)  
**Date:** `2026-12-09` • **Elapsed:** `2.4s` • **Targets:** [`targets_100_eu_dec2026.txt`](targets_100_eu_dec2026.txt)  
**Author:** Ihor Dietochevskyi (OMNISAVALON • Prague, Czech Republic)

---

## Executive Findings (100 / 100 Connected)

| Metric | Observed Result | Engineering & NIS2 Takeaway |
| :--- | :---: | :--- |
| **Reachable Public Endpoints** | `100 / 100` | Standard passive TLS handshakes succeeded across all 100 targets in 2.4s |
| **Chrome Mar 15, 2027 ECDSA P-256 Exposed** | `40 / 100 (40%)` | `40%` carry `KPF-PROBE-CERT-ECDSA-P256-MAR2027` (`secp256r1`), targeted by Google Chrome March 15, 2027 distrust & Mozilla P-256 phase-out |
| **TLSv1.3 vs Legacy TLSv1.2** | `95 TLSv1.3 / 5 TLSv1.2` | Legacy `TLSv1.2` still negotiated on `csas.cz`, `ovhcloud.com`, `ionos.com`, `vodafone.com`, `bosch.com` |
| **PQC Leaf Certificates (ML-DSA / SLH-DSA)** | `0 / 100` | Classical leaf keys only (RSA-2048: 45, ECC (secp256r1): 36, RSA-4096: 8, ECC (secp384r1): 6, RSA: 4, RSA-3072: 1) |
| **Risk Breakdown (`--policy ai-accelerated-2027`)** | `45 CRITICAL / 4 HIGH / 51 MODERATE` | Nearly half (`49%`) sit at `CRITICAL` or `HIGH` pre-deadline urgency |
| **Managed CDN Edge vs Self-Hosted Origin** | `35 Edge / 65 Origin` | 24 Cloudflare, 8 AWS CloudFront, 3 Google Edge vs 65 origin terminations |
| **Leaf Expiry (min / median / max)** | `2d / 77d / 196d` | Shortest observed expiry: `gov.cz` at `2d` remaining on probe date |

---

## Reproduce Locally in One Command

```bash
pip install kpf432-shield
kpf432-shield --probe-file benchmarks/targets_100_eu_dec2026.txt --policy ai-accelerated-2027 --report-html eu-100-audit.html
```

**Need a full repository + CI/CD + X.509/SSH/Kubernetes + CycloneDX 1.6 CBOM NIS2/Chrome-2027 audit in 48 hours (`€790`)?**  
[Order 48h Express Audit €790 (Polar.sh)](https://buy.polar.sh/polar_cl_12XyL6B6CjbyReKFtgIYy4A6F9OhqRWnKgTYB4Y1PjY) • [Order via Creem.io](https://www.creem.io/product/prod_2W6uqL4g0ePSYsqfayOUJ7) • [Team Shield €149](https://buy.polar.sh/polar_cl_dMJIX55p4wxqCdtNOTFGPjTMPGaX86vIQkfft1rtcET) • [Enterprise Shield €490](https://buy.polar.sh/polar_cl_KiMfZlY08hU1e02FaTKBTMyTw74g9RTWQT82Z37UKpY)

---

## Full 100-Endpoint Passive Observation Table

| # | Endpoint | TLS | Cipher | Leaf Cert Key | Expiry | Chrome Mar 2027 P-256 | Edge / Origin | Risk |
| :---: | :--- | :---: | :--- | :--- | :---: | :---: | :--- | :---: |
| 1 | `csob.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA` | `150d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 2 | `kb.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp384r1)` | `52d` | **no** | self-hosted / origin | **MODERATE** |
| 3 | `csas.cz:443` | `TLSv1.2` | `ECDHE-RSA-AES128-GCM-SHA256` | `RSA-2048` | `188d` | **no** | self-hosted / origin | **HIGH** |
| 4 | `airbank.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA` | `-` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 5 | `moneta.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-4096` | `183d` | **no** | Cloudflare (managed CDN edge) | **MODERATE** |
| 6 | `fio.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `135d` | **no** | self-hosted / origin | **MODERATE** |
| 7 | `raiffeisenbank.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `87d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 8 | `revolut.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `62d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 9 | `wise.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `156d` | **no** | Cloudflare (managed CDN edge) | **MODERATE** |
| 10 | `n26.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `78d` | **no** | AWS CloudFront (managed CDN edge) | **MODERATE** |
| 11 | `adyen.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `88d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 12 | `klarna.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `107d` | **no** | AWS CloudFront (managed CDN edge) | **MODERATE** |
| 13 | `stripe.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `151d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 14 | `mollie.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `78d` | **no** | Google Edge | **MODERATE** |
| 15 | `bunq.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `75d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 16 | `twisto.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `71d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 17 | `shoptet.cz:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp384r1)` | `58d` | **no** | self-hosted / origin | **MODERATE** |
| 18 | `alza.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `63d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 19 | `rohlik.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `54d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 20 | `seznam.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-4096` | `79d` | **no** | self-hosted / origin | **MODERATE** |
| 21 | `avast.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `56d` | **no** | self-hosted / origin | **MODERATE** |
| 22 | `jetbrains.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `187d` | **no** | AWS CloudFront (managed CDN edge) | **MODERATE** |
| 23 | `bohemia.net:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `76d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 24 | `mall.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `162d` | **no** | self-hosted / origin | **MODERATE** |
| 25 | `heureka.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `66d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 26 | `ovhcloud.com:443` | `TLSv1.2` | `ECDHE-ECDSA-AES128-GCM-SHA256` | `ECC (secp256r1)` | `80d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 27 | `hetzner.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA` | `51d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 28 | `scaleway.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `72d` | **no** | self-hosted / origin | **MODERATE** |
| 29 | `ionos.com:443` | `TLSv1.2` | `ECDHE-RSA-AES256-GCM-SHA384` | `RSA-4096` | `121d` | **no** | self-hosted / origin | **HIGH** |
| 30 | `telekom.de:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp384r1)` | `113d` | **no** | self-hosted / origin | **MODERATE** |
| 31 | `orange.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `196d` | **no** | self-hosted / origin | **MODERATE** |
| 32 | `telefonica.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `84d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 33 | `vodafone.com:443` | `TLSv1.2` | `ECDHE-RSA-AES256-GCM-SHA384` | `RSA-2048` | `92d` | **no** | self-hosted / origin | **HIGH** |
| 34 | `t-mobile.cz:443` | `TLSv1.3` | `TLS_CHACHA20_POLY1305_SHA256` | `RSA-4096` | `171d` | **no** | self-hosted / origin | **MODERATE** |
| 35 | `o2.cz:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `154d` | **no** | self-hosted / origin | **MODERATE** |
| 36 | `cesnet.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `-` | **no** | self-hosted / origin | **CRITICAL** |
| 37 | `nic.cz:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp384r1)` | `88d` | **no** | self-hosted / origin | **MODERATE** |
| 38 | `europa.eu:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `-` | **no** | self-hosted / origin | **CRITICAL** |
| 39 | `ecb.europa.eu:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `-` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 40 | `cern.ch:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `169d` | **no** | self-hosted / origin | **MODERATE** |
| 41 | `ethz.ch:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `42d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 42 | `gov.cz:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `2d` | **no** | self-hosted / origin | **MODERATE** |
| 43 | `cnb.cz:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-3072` | `90d` | **no** | self-hosted / origin | **MODERATE** |
| 44 | `sbb.ch:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-4096` | `-` | **no** | self-hosted / origin | **CRITICAL** |
| 45 | `post.ch:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-4096` | `-` | **no** | self-hosted / origin | **CRITICAL** |
| 46 | `deutsche-boerse.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-4096` | `36d` | **no** | self-hosted / origin | **MODERATE** |
| 47 | `sap.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `101d` | **no** | self-hosted / origin | **MODERATE** |
| 48 | `siemens.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `191d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 49 | `bosch.com:443` | `TLSv1.2` | `ECDHE-RSA-AES256-GCM-SHA384` | `RSA-2048` | `44d` | **no** | self-hosted / origin | **HIGH** |
| 50 | `nokia.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `53d` | **no** | self-hosted / origin | **MODERATE** |
| 51 | `github.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `49d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 52 | `gitlab.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `154d` | **no** | Cloudflare (managed CDN edge) | **MODERATE** |
| 53 | `cloudflare.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `54d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 54 | `vercel.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `77d` | **no** | self-hosted / origin | **MODERATE** |
| 55 | `netlify.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA` | `58d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 56 | `fly.io:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `52d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 57 | `supabase.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `62d` | **no** | self-hosted / origin | **MODERATE** |
| 58 | `neon.tech:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `80d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 59 | `render.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `67d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 60 | `digitalocean.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `59d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 61 | `linode.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `46d` | **no** | self-hosted / origin | **MODERATE** |
| 62 | `fastly.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `-` | **no** | self-hosted / origin | **CRITICAL** |
| 63 | `akamai.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `132d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 64 | `hashicorp.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `75d` | **no** | self-hosted / origin | **MODERATE** |
| 65 | `docker.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `77d` | **no** | self-hosted / origin | **MODERATE** |
| 66 | `npmjs.org:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `41d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 67 | `pypi.org:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `50d` | **no** | self-hosted / origin | **MODERATE** |
| 68 | `crates.io:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `68d` | **no** | self-hosted / origin | **MODERATE** |
| 69 | `huggingface.co:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `80d` | **no** | AWS CloudFront (managed CDN edge) | **MODERATE** |
| 70 | `zenodo.org:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `55d` | **no** | self-hosted / origin | **MODERATE** |
| 71 | `snyk.io:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `138d` | **no** | self-hosted / origin | **MODERATE** |
| 72 | `datadoghq.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `106d` | **no** | AWS CloudFront (managed CDN edge) | **MODERATE** |
| 73 | `sentry.io:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `73d` | **no** | self-hosted / origin | **MODERATE** |
| 74 | `grafana.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `114d` | **no** | self-hosted / origin | **MODERATE** |
| 75 | `linear.app:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `87d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 76 | `openai.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `64d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 77 | `anthropic.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `53d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 78 | `google.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `47d` | **EXPOSED** | Google Edge | **CRITICAL** |
| 79 | `microsoft.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `97d` | **no** | self-hosted / origin | **MODERATE** |
| 80 | `apple.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `62d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 81 | `amazon.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `117d` | **no** | self-hosted / origin | **MODERATE** |
| 82 | `aws.amazon.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `85d` | **no** | AWS CloudFront (managed CDN edge) | **MODERATE** |
| 83 | `mozilla.org:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `55d` | **no** | Google Edge | **MODERATE** |
| 84 | `signal.org:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `52d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 85 | `proton.me:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-4096` | `46d` | **no** | self-hosted / origin | **MODERATE** |
| 86 | `tuta.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `74d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 87 | `1password.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `78d` | **no** | self-hosted / origin | **MODERATE** |
| 88 | `bitwarden.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `56d` | **no** | self-hosted / origin | **MODERATE** |
| 89 | `tailscale.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp384r1)` | `88d` | **no** | self-hosted / origin | **MODERATE** |
| 90 | `wireguard.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `39d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 91 | `letsencrypt.org:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `87d` | **EXPOSED** | self-hosted / origin | **CRITICAL** |
| 92 | `digicert.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `18d` | **no** | self-hosted / origin | **MODERATE** |
| 93 | `coinbase.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `69d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 94 | `kraken.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `48d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 95 | `binance.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `31d` | **no** | self-hosted / origin | **MODERATE** |
| 96 | `paypal.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `122d` | **no** | self-hosted / origin | **MODERATE** |
| 97 | `shopify.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `87d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 98 | `atlassian.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `192d` | **no** | AWS CloudFront (managed CDN edge) | **MODERATE** |
| 99 | `notion.so:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `31d` | **EXPOSED** | Cloudflare (managed CDN edge) | **CRITICAL** |
| 100 | `figma.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp384r1)` | `192d` | **no** | AWS CloudFront (managed CDN edge) | **MODERATE** |
