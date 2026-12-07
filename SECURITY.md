# Security Policy (`KPF-432 Multi-Basis PQC Shield`)

**Supported Releases:** `1.5.x` / `1.6.x` (`Stratum I — Open Bridge`, `Apache-2.0` + `NOTICE`)  
**Security Contact & Private Disclosure:** [GitHub Security Advisories](https://github.com/OMNISAVALON/kpf432-pqc-shield/security/advisories) (or GitHub Issues for non-sensitive bugs)

---

## 1. Threat Model & Security Boundaries

`KPF-432` operates purely as a **defensive inspection, hygiene, and reference verification toolkit**:

| Surface | Expected Inputs | Security Guarantees & Hardening Boundaries |
| :--- | :--- | :--- |
| **Static CIRG & Infra Auditor (`--audit`)** | Untrusted repository source trees, dependency manifests, Nginx/HAProxy/SSH/WireGuard configs, PEM certificates | Pure stdlib read-only file walk; bounded line parsing; zero shell execution, zero external `openssl` invocation, zero arbitrary code evaluation (`eval`/`exec`) |
| **ASN.1 DER & OpenSSH Parsers** | Arbitrary / potentially malformed X.509 PEM certificates and `.pub` / `authorized_keys` lines | Strict TLV length & negative-offset guards; high-tag continuation cap (`<= 8` octets); OID byte length (`<= 128 B`) & per-arc (`<= 16` octets) DoS caps preventing `int -> str` digit expansion; recursive container depth cap (`<= 24`) and node cap (`2048`); PEM block cap (`128 KiB`) |
| **Live TLS Probe (`--probe`)** | Target hostnames / ports explicitly supplied by the operator | Read-only TLS handshake inspection over Python stdlib `ssl` + timeout enforcement (`ssl` certificate details & protocol/cipher metadata only; no exploitation payloads) |
| **Stdio MCP Server (`--mcp`)** | JSON-RPC 2.0 NDJSON or `Content-Length` framed streams | `_MCP_MAX_PAYLOAD_BYTES` (`4 MiB`) upper cap before reading request buffers; malformed, negative, or oversized `Content-Length` headers return `-32600` cleanly without OOM or crash; read-only / audit-only tool scope (`DEFENSIVE_HARDENING_ONLY`) |
| **Reference Hybrid Signer (`--keygen`, `--sign`, `--verify`)** | Developer keys and artifact manifests | Constant-time equality via `hmac.compare_digest`; strict dict/int/bool type validation; canonical lowercase hex validation (anti-malleability); conjunction verification (`MLWE AND WOTS+/Merkle`); stateful leaf monotonicity & exhaustion guard (`<= 64` CLI leaves) |
| **Provenance & Claim Hygiene (`--audit-claim`)** | Untrusted READMEs, vendor posts, and repository metadata | Deterministic regex/structural anchor evaluation; zero network fetches inside offline claim checks |

---

## 2. Hardening Invariants

1. **Zero Third-Party Dependencies:** Only Python standard library modules (`hashlib`, `hmac`, `ssl`, `socket`, `json`, `struct`, `argparse`, `base64`, `html`, `re`, `datetime`) are used at runtime, minimizing supply-chain surface.
2. **Zero Tracking & Zero Beacon Analytics:** The CLI, MCP server, HTML report generator, and static browser WASM32 verifier never collect usage data or transmit keys, codebases, or diagnostics externally.
3. **Strict Defensive Charter (`DEFENSIVE_HARDENING_ONLY`):** `KPF-432` never performs offensive probing, exploit generation, brute-force attacks, or private-key extraction against external systems.

---

## 3. Cryptographic Reference Scope Notice

The bundled dual-orthogonal signer (`KPF432-HYBRID-MLWE-STATEFUL-WOTSMERKLE-SHAKE256`) uses standard FIPS 202 `SHAKE256` (`hashlib.shake_256` in CLI, `Keccak-f[1600]` in `#![no_std]` Rust `WASM32`). It is a compact reference/research implementation and is **not wire-compatible with NIST FIPS 204 (`ML-DSA`) or FIPS 205 (`SLH-DSA`)**. For regulated production artifact signing, pair `KPF-432` auditing with audited NIST FIPS 204/205 libraries.

---

## 4. Reporting a Vulnerability

Please report suspected parser crashes, memory/CPU DoS vectors, signature-verification bypasses, or MCP framing flaws privately via [GitHub Security Advisories](https://github.com/OMNISAVALON/kpf432-pqc-shield/security/advisories) with a minimal reproduction payload and CLI version (`kpf432-shield --self-test`). We aim to acknowledge reports within 48 hours and publish coordinated fixes with full reporter credit.
