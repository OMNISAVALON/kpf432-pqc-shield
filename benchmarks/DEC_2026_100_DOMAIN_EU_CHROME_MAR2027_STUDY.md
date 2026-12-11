# 100-Domain EU, Czech & Global Cloud TLS / Chrome March 15, 2027 & Live Hybrid PQC KEX Study (v1.8.0)

**Tool:** `kpf432-shield v1.8.0` (passive stdlib TLS + wire-level RFC 8446 `HelloRetryRequest` PQC KEX probe + pure-Python TLS 1.2/1.3 ASN.1 DER full CA chain inspection, zero invasive scanning)  
**Scan Date:** `2026-12-11` • **Concurrent Batch Elapsed:** `14.96s` (+ 1 sequential retry pass) • **Targets:** [`targets_100_eu_dec2026.txt`](targets_100_eu_dec2026.txt)  
**Author:** Ihor Dietochevskyi (OMNISAVALON • Prague, Czech Republic)

> **v1.8.0 Methodology Correction (Peer-Review Driven):** Following engineering peer review after initial `v1.6.0` publication, two systemic blind spots were fixed in `v1.8.0`:
> 1. **CA Chain vs. Subscriber Leaf Separation (`chrome_mar2027_p256_exposed`):** Google Chrome's March 15, 2027 Root Program distrust applies strictly to **CA certificates** (intermediate/root) using `ECDSA P-256`, *not* subscriber leaf keys. `v1.8.0` inspects full wire-level certificate chains on all Python versions (including OpenSSL `< 3.5` / Python `<= 3.12`) and isolates true CA-chain P-256 exposure (`24 / 99`) from harmless P-256 subscriber leaves on P-384/RSA CAs (`15 / 99`, e.g., `adyen.com`, `hetzner.com`, `stripe.com`).
> 2. **Wire-Level Hybrid ML-KEM Detection (`pqc_kex_group`):** Local OpenSSL `3.0.15` previously masked TLS 1.3 hybrid PQC KEX support on tested hosts. `v1.8.0` sends a pure-Python RFC 8446 `ClientHello` with empty `key_share` to observe the server's live `HelloRetryRequest` KEX preference (`X25519MLKEM768` / `SecP256r1MLKEM768`) directly off the wire.

---

## Executive Findings (99 / 100 Connected)

| Metric | Observed Result (`v1.8.0`) | Engineering & NIS2 Takeaway |
| :--- | :---: | :--- |
| **Reachable Public Endpoints** | `99 / 100` | `99` connected (`gov.cz:443` timed out from Prague vantage point) |
| **Live Wire Hybrid PQC KEX (`X25519MLKEM768` / ML-KEM)** | `69 / 99 (69.7%)` | `X25519MLKEM768`: `68`, `SecP256r1MLKEM768`: `1`, classical `X25519`/`secp256r1`: `17` |
| **True Chrome Mar 15, 2027 CA-Chain P-256 Exposure** | `24 / 99 (24.2%)` | Intermediate/root CA in chain uses `secp256r1` (`KPF-PROBE-CA-ECDSA-P256-MAR2027`); `15` additional hosts carry P-256 *leaf* certs under P-384/RSA CAs |
| **TLSv1.3 vs Legacy TLSv1.2** | `94 TLSv1.3 / 5 TLSv1.2` | Legacy `TLSv1.2` still negotiated on `csas.cz, ovhcloud.com, ionos.com, vodafone.com, bosch.com` |
| **PQC Leaf Certificates (`ML-DSA` / `SLH-DSA`)** | `0 / 99` | All public endpoints still use classical RSA/ECC leaf signatures despite `69` deploying hybrid PQC KEX |
| **Risk Breakdown (`--policy ai-accelerated-2027`)** | `42 LOW / 22 MODERATE / 6 HIGH / 30 CRITICAL` | Accurate CA + KEX separation yields `42` green `LOW` endpoints (vs. `0` under leaf-level false positives) |
| **Leaf Expiry (min / median / max)** | `16d / 76d / 194d` | Passive expiry horizon across verified TLS handshakes |

---

## Reproduce Locally in One Command (`v1.8.0+`)

```bash
pip install -U kpf432-shield
kpf432-shield --probe-file benchmarks/targets_100_eu_dec2026.txt --policy ai-accelerated-2027 --report-html eu-100-audit.html
```

---

## Full 100-Endpoint Live Wire Observation Table (`v1.8.0`)

| # | Endpoint | TLS | Hybrid PQC KEX | Chain Certs | CA P-256 Exposed | Leaf Cert | Edge / Origin | Risk |
| :---: | :--- | :---: | :---: | :---: | :---: | :--- | :--- | :---: |
| 1 | `csob.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | leaf-only P-256 | `RSA` | self-hosted / origin | **LOW** |
| 2 | `kb.cz:443` | `TLSv1.3` | `secp256r1` | `3` | no | `ECC (secp384r1)` | self-hosted / origin | **MODERATE** |
| 3 | `csas.cz:443` | `TLSv1.2` | `-` | `2` | no | `RSA-2048` | self-hosted / origin | **HIGH** |
| 4 | `airbank.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `5` | leaf-only P-256 | `RSA` | self-hosted / origin | **CRITICAL** |
| 5 | `moneta.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-4096` | Cloudflare (managed CDN edge) | **LOW** |
| 6 | `fio.cz:443` | `TLSv1.3` | `X25519` | `2` | no | `RSA-2048` | self-hosted / origin | **MODERATE** |
| 7 | `raiffeisenbank.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 8 | `revolut.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 9 | `wise.com:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | Cloudflare (managed CDN edge) | **LOW** |
| 10 | `n26.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | AWS CloudFront (managed CDN edge) | **LOW** |
| 11 | `adyen.com:443` | `TLSv1.3` | `X25519MLKEM768` | `4` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **LOW** |
| 12 | `klarna.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | AWS CloudFront (managed CDN edge) | **LOW** |
| 13 | `stripe.com:443` | `TLSv1.3` | `X25519` | `3` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **MODERATE** |
| 14 | `mollie.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | Google Edge | **LOW** |
| 15 | `bunq.com:443` | `TLSv1.3` | `X25519MLKEM768` | `4` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **LOW** |
| 16 | `twisto.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 17 | `shoptet.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `4` | no | `ECC (secp384r1)` | self-hosted / origin | **LOW** |
| 18 | `alza.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 19 | `rohlik.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 20 | `seznam.cz:443` | `TLSv1.3` | `X25519` | `3` | no | `RSA-4096` | self-hosted / origin | **MODERATE** |
| 21 | `avast.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 22 | `jetbrains.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | AWS CloudFront (managed CDN edge) | **LOW** |
| 23 | `bohemia.net:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 24 | `mall.cz:443` | `TLSv1.3` | `X25519` | `2` | no | `RSA-2048` | self-hosted / origin | **MODERATE** |
| 25 | `heureka.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 26 | `ovhcloud.com:443` | `TLSv1.2` | `-` | `4` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **HIGH** |
| 27 | `hetzner.com:443` | `TLSv1.3` | `X25519` | `2` | leaf-only P-256 | `RSA` | self-hosted / origin | **MODERATE** |
| 28 | `scaleway.com:443` | `TLSv1.3` | `X25519MLKEM768` | `4` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 29 | `ionos.com:443` | `TLSv1.2` | `-` | `4` | no | `RSA-4096` | self-hosted / origin | **HIGH** |
| 30 | `telekom.de:443` | `TLSv1.3` | `X25519` | `3` | no | `ECC (secp384r1)` | self-hosted / origin | **MODERATE** |
| 31 | `orange.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 32 | `telefonica.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 33 | `vodafone.com:443` | `TLSv1.2` | `-` | `2` | no | `RSA-2048` | self-hosted / origin | **HIGH** |
| 34 | `t-mobile.cz:443` | `TLSv1.3` | `secp256r1` | `3` | no | `RSA-4096` | self-hosted / origin | **MODERATE** |
| 35 | `o2.cz:443` | `TLSv1.3` | `secp256r1` | `2` | no | `RSA-2048` | self-hosted / origin | **MODERATE** |
| 36 | `cesnet.cz:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **CRITICAL** |
| 37 | `nic.cz:443` | `TLSv1.3` | `X25519` | `4` | no | `ECC (secp384r1)` | self-hosted / origin | **MODERATE** |
| 38 | `europa.eu:443` | `TLSv1.3` | `secp256r1` | `2` | no | `RSA-2048` | self-hosted / origin | **CRITICAL** |
| 39 | `ecb.europa.eu:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | **EXPOSED (CA)** | `ECC (secp256r1)` | self-hosted / origin | **CRITICAL** |
| 40 | `cern.ch:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 41 | `ethz.ch:443` | `TLSv1.3` | `X25519` | `4` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **MODERATE** |
| 42 | `gov.cz:443` | `TIMEOUT` | `-` | `0` | **-** | `unreachable` | unreachable | **HIGH** |
| 43 | `cnb.cz:443` | `TLSv1.3` | `secp256r1` | `2` | no | `RSA-3072` | self-hosted / origin | **MODERATE** |
| 44 | `sbb.ch:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-4096` | self-hosted / origin | **CRITICAL** |
| 45 | `post.ch:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-4096` | self-hosted / origin | **CRITICAL** |
| 46 | `deutsche-boerse.com:443` | `TLSv1.3` | `X25519` | `3` | no | `RSA-4096` | self-hosted / origin | **MODERATE** |
| 47 | `sap.com:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 48 | `siemens.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | self-hosted / origin | **CRITICAL** |
| 49 | `bosch.com:443` | `TLSv1.2` | `-` | `2` | no | `RSA-2048` | self-hosted / origin | **HIGH** |
| 50 | `nokia.com:443` | `TLSv1.3` | `X25519` | `3` | no | `RSA-2048` | self-hosted / origin | **MODERATE** |
| 51 | `github.com:443` | `TLSv1.3` | `X25519` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | self-hosted / origin | **CRITICAL** |
| 52 | `gitlab.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | Cloudflare (managed CDN edge) | **LOW** |
| 53 | `cloudflare.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 54 | `vercel.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 55 | `netlify.com:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | leaf-only P-256 | `RSA` | self-hosted / origin | **LOW** |
| 56 | `fly.io:443` | `TLSv1.3` | `X25519MLKEM768` | `4` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **LOW** |
| 57 | `supabase.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 58 | `neon.tech:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 59 | `render.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 60 | `digitalocean.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 61 | `linode.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 62 | `fastly.com:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | self-hosted / origin | **CRITICAL** |
| 63 | `akamai.com:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **LOW** |
| 64 | `hashicorp.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 65 | `docker.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 66 | `npmjs.org:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 67 | `pypi.org:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 68 | `crates.io:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 69 | `huggingface.co:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | AWS CloudFront (managed CDN edge) | **LOW** |
| 70 | `zenodo.org:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 71 | `snyk.io:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 72 | `datadoghq.com:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | AWS CloudFront (managed CDN edge) | **LOW** |
| 73 | `sentry.io:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 74 | `grafana.com:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 75 | `linear.app:443` | `TLSv1.3` | `classical/HRR-n/a` | `4` | no | `ECC (secp384r1)` | Cloudflare (managed CDN edge) | **MODERATE** |
| 76 | `openai.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 77 | `anthropic.com:443` | `TLSv1.3` | `X25519MLKEM768` | `4` | leaf-only P-256 | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **LOW** |
| 78 | `google.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Google Edge | **CRITICAL** |
| 79 | `microsoft.com:443` | `TLSv1.3` | `SecP256r1MLKEM768` | `4` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 80 | `apple.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | self-hosted / origin | **CRITICAL** |
| 81 | `amazon.com:443` | `TLSv1.3` | `X25519` | `3` | no | `RSA-2048` | self-hosted / origin | **MODERATE** |
| 82 | `aws.amazon.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | AWS CloudFront (managed CDN edge) | **LOW** |
| 83 | `mozilla.org:443` | `TLSv1.3` | `classical/HRR-n/a` | `1` | no | `RSA-2048` | Google Edge | **MODERATE** |
| 84 | `signal.org:443` | `TLSv1.3` | `classical/HRR-n/a` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 85 | `proton.me:443` | `TLSv1.3` | `classical/HRR-n/a` | `3` | no | `RSA-4096` | self-hosted / origin | **MODERATE** |
| 86 | `tuta.com:443` | `TLSv1.3` | `classical/HRR-n/a` | `1` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **MODERATE** |
| 87 | `1password.com:443` | `TLSv1.3` | `classical/HRR-n/a` | `3` | no | `RSA-2048` | self-hosted / origin | **MODERATE** |
| 88 | `bitwarden.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 89 | `tailscale.com:443` | `TLSv1.3` | `classical/HRR-n/a` | `1` | no | `ECC (secp384r1)` | self-hosted / origin | **MODERATE** |
| 90 | `wireguard.com:443` | `TLSv1.3` | `classical/HRR-n/a` | `1` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **MODERATE** |
| 91 | `letsencrypt.org:443` | `TLSv1.3` | `X25519MLKEM768` | `4` | leaf-only P-256 | `ECC (secp256r1)` | self-hosted / origin | **LOW** |
| 92 | `digicert.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 93 | `coinbase.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 94 | `kraken.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 95 | `binance.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 96 | `paypal.com:443` | `TLSv1.3` | `X25519MLKEM768` | `2` | no | `RSA-2048` | self-hosted / origin | **LOW** |
| 97 | `shopify.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 98 | `atlassian.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `RSA-2048` | AWS CloudFront (managed CDN edge) | **LOW** |
| 99 | `notion.so:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | **EXPOSED (CA)** | `ECC (secp256r1)` | Cloudflare (managed CDN edge) | **CRITICAL** |
| 100 | `figma.com:443` | `TLSv1.3` | `X25519MLKEM768` | `3` | no | `ECC (secp384r1)` | AWS CloudFront (managed CDN edge) | **LOW** |
