# Public TLS & Post-Quantum Readiness Benchmark (40 Endpoints — Dec 6, 2026)

**Tool:** `kpf432-shield v1.4.0` (passive TLS handshake + pure-Python ASN.1 DER leaf certificate inspection, zero invasive scanning)  
**Date:** `2026-12-06` • **Targets:** [`benchmarks/targets_40_dec2026.txt`](targets_40_dec2026.txt)  
**Author:** Ihor Dietochevskyi (OMNISAVALON)

---

## Executive Findings (40 / 40 Connected)

| Metric | Observed Value | Engineering Takeaway |
| :--- | :---: | :--- |
| **Reachable Endpoints** | `40 / 40` | All 40 public targets completed standard TLS handshakes cleanly |
| **TLSv1.3 Negotiated** | `39 / 40` | High transport adoption (`TLSv1.2` still observed on `1` target) |
| **PQC Leaf Certificates (ML-DSA / SLH-DSA)** | `0 / 40` | **100% classical leaf identities** (`21` ECC `secp256r1`, `18` RSA-2048/RSA, `1` RSA-4096) — WebPKI leaf rotation remains the pre-2027/2030 gap |
| **Managed CDN / Edge vs Origin** | `18 Edge / 22 Origin` | `11` Cloudflare, `5` Google Edge, `2` AWS CloudFront, `22` self-hosted / origin TLS terminations |
| **Leaf Certificate Expiry (min / median / max)** | `7d / 67d / 160d` | Short-lived automation is working, though tight expiry windows require continuous monitoring |

---

## Full 40-Endpoint Table (Raw Passive Observation)

| Endpoint | TLS | Cipher | Leaf Cert Key | Expiry | Edge / Origin | Risk |
| :--- | :---: | :--- | :--- | :---: | :--- | :---: |
| `openai.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `67d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `anthropic.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `57d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `deepmind.google:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `43d` | Google Edge | **MODERATE** |
| `huggingface.co:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `83d` | AWS CloudFront (managed CDN edge) | **MODERATE** |
| `mistral.ai:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `32d` | Google Edge | **MODERATE** |
| `cohere.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `47d` | self-hosted / origin | **MODERATE** |
| `perplexity.ai:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `86d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `x.ai:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `88d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `cloudflare.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `57d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `aws.amazon.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `88d` | AWS CloudFront (managed CDN edge) | **MODERATE** |
| `cloud.google.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `50d` | Google Edge | **MODERATE** |
| `azure.microsoft.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `117d` | self-hosted / origin | **MODERATE** |
| `fastly.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `-` | self-hosted / origin | **CRITICAL** |
| `akamai.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `135d` | self-hosted / origin | **MODERATE** |
| `vercel.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `80d` | self-hosted / origin | **MODERATE** |
| `netlify.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA` | `61d` | self-hosted / origin | **MODERATE** |
| `github.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `52d` | self-hosted / origin | **MODERATE** |
| `gitlab.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `157d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `pypi.org:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `53d` | self-hosted / origin | **MODERATE** |
| `npmjs.org:443` | `TLSv1.2` | `ECDHE-ECDSA-AES128-GCM-SHA256` | `ECC (secp256r1)` | `45d` | Cloudflare (managed CDN edge) | **HIGH** |
| `crates.io:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `72d` | self-hosted / origin | **MODERATE** |
| `hub.docker.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `55d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `stackoverflow.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `88d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `dev.to:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `160d` | self-hosted / origin | **MODERATE** |
| `wireguard.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `42d` | self-hosted / origin | **MODERATE** |
| `nist.gov:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `88d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `openssl.org:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `79d` | Google Edge | **MODERATE** |
| `letsencrypt.org:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `88d` | self-hosted / origin | **MODERATE** |
| `proton.me:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-4096` | `50d` | self-hosted / origin | **MODERATE** |
| `mullvad.net:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `31d` | self-hosted / origin | **MODERATE** |
| `tailscale.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `7d` | self-hosted / origin | **MODERATE** |
| `1password.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `81d` | self-hosted / origin | **MODERATE** |
| `wikipedia.org:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `ECC (secp256r1)` | `27d` | self-hosted / origin | **MODERATE** |
| `mozilla.org:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `RSA-2048` | `59d` | Google Edge | **MODERATE** |
| `kernel.org:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `84d` | self-hosted / origin | **MODERATE** |
| `debian.org:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `36d` | self-hosted / origin | **MODERATE** |
| `stripe.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `154d` | self-hosted / origin | **MODERATE** |
| `shopify.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `31d` | Cloudflare (managed CDN edge) | **MODERATE** |
| `reddit.com:443` | `TLSv1.3` | `TLS_AES_128_GCM_SHA256` | `RSA-2048` | `72d` | self-hosted / origin | **MODERATE** |
| `news.ycombinator.com:443` | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` | `ECC (secp256r1)` | `75d` | self-hosted / origin | **MODERATE** |

---

## Reproduce in 10 Seconds (Zero Third-Party Dependencies)

```bash
pip install -U kpf432-shield
kpf432-shield --probe-file benchmarks/targets_40_dec2026.txt --report-html dec2026-tls-report.html --out dec2026-tls-probe.json
```

### Audit Local WireGuard v1 (`PresharedKey`) + OpenSSL `< 3.5` + TLS Ahead of 2027

With WireGuard v2 post-quantum upgrades still under design, audit your current configs immediately:

```bash
kpf432-shield --audit /etc/wireguard --policy ai-accelerated-2027 --report-html wg-audit.html
```
