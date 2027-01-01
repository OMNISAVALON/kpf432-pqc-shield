#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KPF-432 Multi-Basis PQC Shield, 8-Axis Holistic Balance Radar, TLS Probe & MCP (v2.0.0)
=========================================================================================
100% pure Python 3.12 stdlib (0 external packages, 0 third-party runtime dependencies, 0 tracking):
- Standard FIPS 202 SHAKE256 XOF & digest via Python stdlib hashlib.shake_256
- Root 1: Structured algebraic lattice Module-LWE / Module-SIS (q=8380417, n=256, k=4, l=4, NTT)
- Root 2: Stateful hash-tree WOTS+ (w=16, L=67) + Merkle tree (H=6, 64 one-time leaves)
- Strict Dual-Orthogonal Conjunction (requires BOTH independent roots to pass)
- 8-Axis Holistic Resilience Radar (`evaluate_holistic_resilience_radar`): weak-link harmonic
  index + anti-skew rebalance directives across mathematics, perimeter, inventory, agility,
  code hygiene, defensive sovereignty, provenance/license integrity, and information/claim hygiene
- Provenance & License Integrity Auditor (`audit_provenance_and_license_integrity`): catches missing
  attribution/anchors, Dual-License vs permissive metadata mismatches, and unencrypted HTTP dep URLs
- Security News & Claim Hygiene Verifier (`evaluate_claim_and_news_hygiene` / `--audit-claim` / MCP):
  separates verifiable engineering signals (NIST FIPS/RFC/CVE/reproducible commands) from hype/FUD
- Infrastructure Perimeter Scanner: pure-Python ASN.1 DER X.509 & OpenSSH wire parsers,
  TLS/Nginx/HAProxy/OpenSSL (<3.5), WireGuard PSK, sshd_config, Kubernetes cert-manager, Dockerfile
- Live TLS Endpoint Probe (--probe / --probe-file): TLS protocol, cipher, cert DER bits & CDN vs self-hosted
- Executive HTML/PDF Report (--report-html) with embedded 8-axis Kintsugi SVG Radar + Built-in stdio MCP Server (--mcp)
- Tiered Crypto-Agility Policy Modes (`observe` -> `hybrid` -> `enforce` | `ai-accelerated-2027`) & Ratchet Baseline
- CIRG Algorithm Diversity Auditor + CycloneDX 1.6 CBOM + SARIF 2.1.0 (`baselineState`) export
- Deterministic Unicode Hygiene Gate (CVE-2021-42574 BiDi overrides, zero-width, stray tokens)

Scope Notice:
  The bundled dual-root signer is a compact, zero-dependency reference/research implementation
  over SHAKE256 (not wire-compatible with NIST FIPS 204/205). Use audited NIST ML-DSA + SLH-DSA
  libraries for regulated production signing. Strictly defensive hardening only.

Author: Ihor Dietochevskyi (OMNISAVALON)
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import html
import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


VERSION = "2.0.0"
BRAND_TITLE = "QGate PQ (Powered by KPF-432 Core)"

LATTICE_N = 256
LATTICE_Q = 8_380_417
LATTICE_PSI = 1753
LATTICE_PSI_INV = 731_434
LATTICE_N_INV = 8_347_681
LATTICE_K = 4
LATTICE_L = 4
LATTICE_ETA = 2
LATTICE_TAU = 39
LATTICE_BETA = 78
LATTICE_GAMMA1 = 131_072

WOTS_N = 32
WOTS_W = 16
WOTS_W_MAX = 15
WOTS_LEN = 67
MERKLE_HEIGHT = 6
MERKLE_LEAVES = 1 << MERKLE_HEIGHT  # 64 one-time leaves (stateful)

SUITE_ID = "KPF432-HYBRID-MLWE-STATEFUL-WOTSMERKLE-SHAKE256"
MLWE_SCHEME = "KPF432-REF-MLWE-K4L4-SHAKE256"
WOTS_SCHEME = "KPF432-STATEFUL-WOTSP-MERKLE-H6-SHAKE256"


def shake256_bytes(data: Union[bytes, str], out_len: int = 32) -> bytes:
    """Standard FIPS 202 SHAKE256 extendable-output digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return hashlib.shake_256(raw).digest(out_len)


def shake256_hex(data: Union[bytes, str], out_len: int = 32) -> str:
    return shake256_bytes(data, out_len).hex()


def _ct_equal(a_str: str, b_str: str) -> bool:
    return hmac.compare_digest((a_str or "").encode("utf-8"), (b_str or "").encode("utf-8"))


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    clean = "".join(str(text or "").split())
    pad = (-len(clean)) % 4
    return base64.urlsafe_b64decode(clean + ("=" * pad))


# =============================================================================
# ROOT 1: STRUCTURED ALGEBRAIC LATTICE (MODULE-LWE k=4, l=4 / NTT q=8380417)
# =============================================================================

_PSI_POWS = tuple(pow(LATTICE_PSI, i, LATTICE_Q) for i in range(LATTICE_N))
_PSI_INV_POWS = tuple(pow(LATTICE_PSI_INV, i, LATTICE_Q) for i in range(LATTICE_N))


def _bit_rev8(x: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


_BIT_REV = tuple(_bit_rev8(i) for i in range(LATTICE_N))


def _centered_mod_q(x: int) -> int:
    r = int(x) % LATTICE_Q
    return r - LATTICE_Q if r > (LATTICE_Q // 2) else r


def _ntt_inplace(buf: List[int], inverse: bool = False) -> None:
    for i in range(LATTICE_N):
        j = _BIT_REV[i]
        if i < j:
            buf[i], buf[j] = buf[j], buf[i]
    root = (LATTICE_PSI_INV * LATTICE_PSI_INV) % LATTICE_Q if inverse else (LATTICE_PSI * LATTICE_PSI) % LATTICE_Q
    length = 2
    while length <= LATTICE_N:
        half = length >> 1
        wlen = pow(root, LATTICE_N // length, LATTICE_Q)
        for start in range(0, LATTICE_N, length):
            w = 1
            for j in range(half):
                u = buf[start + j]
                v = (buf[start + j + half] * w) % LATTICE_Q
                a_uv = u + v
                if a_uv >= LATTICE_Q:
                    a_uv -= LATTICE_Q
                s_uv = u - v
                if s_uv < 0:
                    s_uv += LATTICE_Q
                buf[start + j] = a_uv
                buf[start + j + half] = s_uv
                w = (w * wlen) % LATTICE_Q
        length <<= 1
    if inverse:
        for k in range(LATTICE_N):
            buf[k] = (buf[k] * LATTICE_N_INV) % LATTICE_Q


def _poly_mul(a: Sequence[int], b: Sequence[int]) -> List[int]:
    fa = [((int(a[i]) % LATTICE_Q) * _PSI_POWS[i]) % LATTICE_Q for i in range(LATTICE_N)]
    fb = [((int(b[i]) % LATTICE_Q) * _PSI_POWS[i]) % LATTICE_Q for i in range(LATTICE_N)]
    _ntt_inplace(fa, inverse=False)
    _ntt_inplace(fb, inverse=False)
    fc = [(fa[i] * fb[i]) % LATTICE_Q for i in range(LATTICE_N)]
    _ntt_inplace(fc, inverse=True)
    return [(fc[i] * _PSI_INV_POWS[i]) % LATTICE_Q for i in range(LATTICE_N)]


def _poly_add(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [(int(x) + int(y)) % LATTICE_Q for x, y in zip(a, b)]


def _poly_sub(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [(int(x) - int(y)) % LATTICE_Q for x, y in zip(a, b)]


def _xof(seed: bytes, label: bytes, out_len: int) -> bytes:
    return shake256_bytes(seed + b"::" + label, out_len)


def _expand_mat_a(rho: bytes) -> List[List[List[int]]]:
    """Unbiased 23-bit rejection sampling of A in R_q^{k x l}."""
    mat: List[List[List[int]]] = []
    for i in range(LATTICE_K):
        row: List[List[int]] = []
        for j in range(LATTICE_L):
            coeffs: List[int] = []
            ctr = 0
            while len(coeffs) < LATTICE_N:
                stream = _xof(rho, f"A:{i}:{j}:{ctr}".encode("ascii"), 1024)
                ctr += 1
                pos = 0
                while pos + 3 <= len(stream) and len(coeffs) < LATTICE_N:
                    val = (stream[pos] | (stream[pos + 1] << 8) | (stream[pos + 2] << 16)) & 0x7FFFFF
                    pos += 3
                    if val < LATTICE_Q:
                        coeffs.append(val)
            row.append(coeffs)
        mat.append(row)
    return mat


def _sample_eta(seed: bytes, tag: str, count: int) -> List[List[int]]:
    """Unbiased nibble rejection sampling in [-ETA, +ETA] for eta=2 (accept nibbles < 5)."""
    out: List[List[int]] = []
    for idx in range(count):
        coeffs: List[int] = []
        ctr = 0
        while len(coeffs) < LATTICE_N:
            st = _xof(seed, f"{tag}:{idx}:{ctr}".encode("ascii"), 512)
            ctr += 1
            for b in st:
                t0 = b & 0x0F
                if t0 < 5 and len(coeffs) < LATTICE_N:
                    coeffs.append(LATTICE_ETA - t0)
                t1 = (b >> 4) & 0x0F
                if t1 < 5 and len(coeffs) < LATTICE_N:
                    coeffs.append(LATTICE_ETA - t1)
                if len(coeffs) >= LATTICE_N:
                    break
        out.append(coeffs)
    return out


def _sample_gamma1(seed: bytes, nonce: int, count: int) -> List[List[int]]:
    """Unbiased 18-bit rejection sampling in [-(GAMMA1 - 1), +(GAMMA1 - 1)]."""
    span = 2 * LATTICE_GAMMA1 - 1  # 262,143 (< 2^18)
    out: List[List[int]] = []
    for idx in range(count):
        coeffs: List[int] = []
        ctr = 0
        while len(coeffs) < LATTICE_N:
            st = _xof(seed, f"MASK:{nonce}:{idx}:{ctr}".encode("ascii"), 1024)
            ctr += 1
            pos = 0
            while pos + 3 <= len(st) and len(coeffs) < LATTICE_N:
                val = (st[pos] | (st[pos + 1] << 8) | (st[pos + 2] << 16)) & 0x3FFFF
                pos += 3
                if val < span:
                    coeffs.append(val - (LATTICE_GAMMA1 - 1))
        out.append(coeffs)
    return out


def _sample_challenge(c_seed: bytes) -> List[int]:
    """Sample sparse challenge c with exact Hamming weight TAU=39 and coeffs in {-1, 0, +1}."""
    c = [0] * LATTICE_N
    st = _xof(c_seed, b"CHALLENGE_TAU", 512)
    sign_bits = int.from_bytes(st[:8], "little")
    pos = 8
    filled = 0
    used = set()
    ctr = 1
    while filled < LATTICE_TAU:
        if pos >= len(st):
            st = _xof(c_seed, f"CHALLENGE_TAU:{ctr}".encode("ascii"), 256)
            ctr += 1
            pos = 0
        idx = st[pos]  # exact uniform byte in 0..255
        pos += 1
        if idx not in used:
            used.add(idx)
            c[idx] = -1 if ((sign_bits >> (filled % 64)) & 1) else 1
            filled += 1
    return c


def _mat_vec_mul(mat: Sequence[Sequence[Sequence[int]]], vec: Sequence[Sequence[int]]) -> List[List[int]]:
    out: List[List[int]] = []
    for row in mat:
        acc = [0] * LATTICE_N
        for a_poly, v_poly in zip(row, vec):
            acc = _poly_add(acc, _poly_mul(a_poly, v_poly))
        out.append(acc)
    return out


def _pack_mod_q(vec: Sequence[Sequence[int]]) -> bytes:
    return b"".join(struct.pack(f"<{len(p)}i", *[int(x) % LATTICE_Q for x in p]) for p in vec)


def _pack_centered(vec: Sequence[Sequence[int]]) -> bytes:
    return b"".join(struct.pack(f"<{len(p)}i", *[_centered_mod_q(x) for x in p]) for p in vec)


def _unpack_vec(raw: bytes, count: int) -> List[List[int]]:
    expected = count * LATTICE_N * 4
    if len(raw) != expected:
        raise ValueError(f"Expected {expected} bytes, got {len(raw)}")
    step = LATTICE_N * 4
    return [list(struct.unpack(f"<{LATTICE_N}i", raw[i * step : (i + 1) * step])) for i in range(count)]


def _inf_norm(vec: Sequence[Sequence[int]]) -> int:
    return max((abs(int(v)) for p in vec for v in p), default=0)


def mlwe_keygen(seed_bytes: bytes) -> Dict[str, Any]:
    rho = shake256_bytes(b"VRM_LWE_RHO::" + seed_bytes, 32)
    s_seed = shake256_bytes(b"VRM_LWE_S::" + seed_bytes, 32)
    k_seed = shake256_bytes(b"VRM_LWE_K::" + seed_bytes, 32)
    mat_a = _expand_mat_a(rho)
    s1 = _sample_eta(s_seed, "S1", LATTICE_L)
    s2 = _sample_eta(s_seed, "S2", LATTICE_K)
    as1 = _mat_vec_mul(mat_a, s1)
    t = [_poly_add(a, b) for a, b in zip(as1, s2)]
    t_bytes = _pack_mod_q(t)
    pk_b64 = _b64u_encode(rho + t_bytes)
    key_id = shake256_hex(rho + t_bytes, 16)[:24]
    return {
        "public_key": {
            "scheme": MLWE_SCHEME,
            "key_id": key_id,
            "rho_hex": rho.hex(),
            "t_b64": _b64u_encode(t_bytes),
            "pk_b64": pk_b64,
        },
        "secret_key": {
            "scheme": MLWE_SCHEME,
            "key_id": key_id,
            "rho_hex": rho.hex(),
            "k_seed_hex": k_seed.hex(),
            "t_b64": _b64u_encode(t_bytes),
            "s1_b64": _b64u_encode(_pack_centered(s1)),
            "s2_b64": _b64u_encode(_pack_centered(s2)),
        },
    }


def mlwe_sign(sk: Dict[str, Any], msg_bytes: bytes) -> Dict[str, Any]:
    rho = bytes.fromhex(str(sk["rho_hex"]))
    k_seed = bytes.fromhex(str(sk["k_seed_hex"]))
    t_bytes = _b64u_decode(str(sk["t_b64"]))
    s1 = _unpack_vec(_b64u_decode(str(sk["s1_b64"])), LATTICE_L)
    s2 = _unpack_vec(_b64u_decode(str(sk["s2_b64"])), LATTICE_K)
    mat_a = _expand_mat_a(rho)
    msg_hash = shake256_bytes(msg_bytes, 32)
    mask_seed = shake256_bytes(k_seed + msg_hash, 32)
    bound = LATTICE_GAMMA1 - LATTICE_BETA
    for nonce in range(1, 512):
        y1 = _sample_gamma1(mask_seed, nonce * 2, LATTICE_L)
        y2 = _sample_gamma1(mask_seed, nonce * 2 + 1, LATTICE_K)
        ay1 = _mat_vec_mul(mat_a, y1)
        w = [_poly_add(a, b) for a, b in zip(ay1, y2)]
        w_bytes = _pack_mod_q(w)
        c_seed = shake256_bytes(rho + t_bytes + w_bytes + msg_hash, 32)
        c_poly = _sample_challenge(c_seed)
        cs1 = [_poly_mul(c_poly, p) for p in s1]
        cs2 = [_poly_mul(c_poly, p) for p in s2]
        z1 = [[_centered_mod_q(y1[i][k] + cs1[i][k]) for k in range(LATTICE_N)] for i in range(LATTICE_L)]
        z2 = [[_centered_mod_q(y2[i][k] + cs2[i][k]) for k in range(LATTICE_N)] for i in range(LATTICE_K)]
        nz1, nz2 = _inf_norm(z1), _inf_norm(z2)
        if nz1 < bound and nz2 < bound:
            return {
                "scheme": MLWE_SCHEME,
                "key_id": str(sk.get("key_id") or ""),
                "c_seed_hex": c_seed.hex(),
                "z1_b64": _b64u_encode(_pack_centered(z1)),
                "z2_b64": _b64u_encode(_pack_centered(z2)),
                "norm_z1": nz1,
                "norm_z2": nz2,
                "attempts": nonce,
            }
    raise RuntimeError("Exceeded Module-LWE rejection sampling iterations")


def mlwe_verify(pk: Dict[str, Any], msg_bytes: bytes, sig: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(pk, dict) or not isinstance(sig, dict):
        return {"valid": False, "reason": "INVALID_PAYLOAD_TYPE"}
    try:
        rho_hex = str(pk["rho_hex"])
        rho = bytes.fromhex(rho_hex)
        if len(rho) != 32:
            return {"valid": False, "reason": "INVALID_RHO_LENGTH"}
        t_bytes = _b64u_decode(str(pk["t_b64"]))
        t = _unpack_vec(t_bytes, LATTICE_K)
        z1 = _unpack_vec(_b64u_decode(str(sig["z1_b64"])), LATTICE_L)
        z2 = _unpack_vec(_b64u_decode(str(sig["z2_b64"])), LATTICE_K)
        c_seed_hex = str(sig.get("c_seed_hex") or "")
        c_seed = bytes.fromhex(c_seed_hex)
        if len(c_seed) != 32:
            return {"valid": False, "reason": "INVALID_CHALLENGE_LENGTH"}
        if c_seed_hex != c_seed.hex() or rho_hex != rho.hex():
            return {"valid": False, "reason": "NON_CANONICAL_HEX"}
    except Exception as exc:
        return {"valid": False, "reason": f"DECODE_ERROR:{exc}"}
    bound = LATTICE_GAMMA1 - LATTICE_BETA
    if _inf_norm(z1) >= bound or _inf_norm(z2) >= bound:
        return {"valid": False, "reason": "NORM_BOUND_EXCEEDED"}
    mat_a = _expand_mat_a(rho)
    c_poly = _sample_challenge(c_seed)
    az1_plus_z2 = [_poly_add(a, b) for a, b in zip(_mat_vec_mul(mat_a, z1), z2)]
    ct = [_poly_mul(c_poly, p) for p in t]
    w_prime = [_poly_sub(a, b) for a, b in zip(az1_plus_z2, ct)]
    w_prime_bytes = _pack_mod_q(w_prime)
    msg_hash = shake256_bytes(msg_bytes, 32)
    recomputed = shake256_bytes(rho + t_bytes + w_prime_bytes + msg_hash, 32).hex()
    matched = _ct_equal(c_seed_hex, recomputed)
    return {"valid": matched, "reason": "VERIFIED" if matched else "CHALLENGE_MISMATCH"}


# =============================================================================
# ROOT 2: STATEFUL HASH-BASED WOTS+ / MERKLE H=6 (64 ONE-TIME LEAVES, SHAKE256)
# =============================================================================


def _wots_f(pk_seed: bytes, leaf_idx: int, chain_idx: int, step_idx: int, val32: bytes) -> bytes:
    return shake256_bytes(
        b"KPF432_F" + pk_seed + struct.pack("<HHH", leaf_idx, chain_idx, step_idx) + val32,
        WOTS_N,
    )


def _wots_sk(sk_seed: bytes, pk_seed: bytes, leaf_idx: int, chain_idx: int) -> bytes:
    return shake256_bytes(
        b"KPF432_S" + sk_seed + pk_seed + struct.pack("<HH", leaf_idx, chain_idx),
        WOTS_N,
    )


def _wots_chain(pk_seed: bytes, leaf_idx: int, chain_idx: int, start_step: int, steps: int, val32: bytes) -> bytes:
    cur = val32
    for offset in range(steps):
        cur = _wots_f(pk_seed, leaf_idx, chain_idx, start_step + offset, cur)
    return cur


def _msg_to_digits(msg32: bytes) -> List[int]:
    digits: List[int] = []
    csum = 0
    for b in msg32:
        hi = (b >> 4) & 0x0F
        lo = b & 0x0F
        digits.append(hi)
        digits.append(lo)
        csum += (WOTS_W_MAX - hi) + (WOTS_W_MAX - lo)
    digits.append((csum >> 8) & 0x0F)
    digits.append((csum >> 4) & 0x0F)
    digits.append(csum & 0x0F)
    return digits


def _merkle_node(pk_seed: bytes, height: int, index: int, left32: bytes, right32: bytes) -> bytes:
    return shake256_bytes(b"KPF432_N" + pk_seed + struct.pack("<HH", height, index) + left32 + right32, WOTS_N)


def _wots_pk_leaf(sk_seed: bytes, pk_seed: bytes, leaf_idx: int) -> bytes:
    chains = [
        _wots_chain(pk_seed, leaf_idx, c_idx, 0, WOTS_W_MAX, _wots_sk(sk_seed, pk_seed, leaf_idx, c_idx))
        for c_idx in range(WOTS_LEN)
    ]
    return shake256_bytes(b"KPF432_L" + pk_seed + struct.pack("<H", leaf_idx) + b"".join(chains), WOTS_N)


def _build_merkle_levels(sk_seed: bytes, pk_seed: bytes) -> List[List[bytes]]:
    cur = [_wots_pk_leaf(sk_seed, pk_seed, idx) for idx in range(MERKLE_LEAVES)]
    levels: List[List[bytes]] = [cur]
    for h in range(1, MERKLE_HEIGHT + 1):
        nxt = [_merkle_node(pk_seed, h, i // 2, cur[i], cur[i + 1]) for i in range(0, len(cur), 2)]
        levels.append(nxt)
        cur = nxt
    return levels


def wots_keygen(seed_bytes: bytes) -> Dict[str, Any]:
    sk_seed = shake256_bytes(b"KPF432_SK_SEED::" + seed_bytes, 32)
    sk_prf = shake256_bytes(b"KPF432_SK_PRF::" + seed_bytes, 32)
    pk_seed = shake256_bytes(b"KPF432_PK_SEED::" + seed_bytes, 32)
    levels = _build_merkle_levels(sk_seed, pk_seed)
    pk_root = levels[MERKLE_HEIGHT][0]
    key_id = shake256_hex(pk_seed + pk_root, 16)[:24]
    return {
        "public_key": {
            "scheme": WOTS_SCHEME,
            "key_id": key_id,
            "pk_seed_hex": pk_seed.hex(),
            "pk_root_hex": pk_root.hex(),
            "merkle_height": MERKLE_HEIGHT,
            "max_leaves": MERKLE_LEAVES,
            "wots_w": WOTS_W,
            "wots_chains": WOTS_LEN,
        },
        "secret_key": {
            "scheme": WOTS_SCHEME,
            "key_id": key_id,
            "sk_seed_hex": sk_seed.hex(),
            "sk_prf_hex": sk_prf.hex(),
            "pk_seed_hex": pk_seed.hex(),
            "pk_root_hex": pk_root.hex(),
            "next_leaf_idx": 0,
            "max_leaves": MERKLE_LEAVES,
            "levels_b64": [[_b64u_encode(n) for n in lvl] for lvl in levels],
        },
    }


def wots_sign(sk: Dict[str, Any], msg_bytes: bytes) -> Dict[str, Any]:
    """Sign once using the strict monotonic one-time leaf counter (XMSS-style)."""
    leaf_idx = int(sk.get("next_leaf_idx", 0))
    if leaf_idx < 0 or leaf_idx >= MERKLE_LEAVES:
        raise RuntimeError("STATEFUL_WOTS_LEAVES_EXHAUSTED: generate a fresh keypair")
    sk["next_leaf_idx"] = leaf_idx + 1

    sk_seed = bytes.fromhex(str(sk["sk_seed_hex"]))
    sk_prf = bytes.fromhex(str(sk["sk_prf_hex"]))
    pk_seed = bytes.fromhex(str(sk["pk_seed_hex"]))
    pk_root = bytes.fromhex(str(sk["pk_root_hex"]))
    msg_hash = shake256_bytes(msg_bytes, 32)
    r_bytes = shake256_bytes(b"KPF432_R::" + sk_prf + struct.pack("<H", leaf_idx) + msg_hash, 32)
    m_dig = shake256_bytes(b"KPF432_MSG::" + r_bytes + pk_seed + pk_root + msg_hash, 32)
    levels = [[_b64u_decode(item) for item in lvl] for lvl in sk["levels_b64"]]
    digits = _msg_to_digits(m_dig)
    sig_bytes = b"".join(
        _wots_chain(pk_seed, leaf_idx, c_idx, 0, d, _wots_sk(sk_seed, pk_seed, leaf_idx, c_idx))
        for c_idx, d in enumerate(digits)
    )
    auth_parts: List[bytes] = []
    idx = leaf_idx
    for h in range(MERKLE_HEIGHT):
        auth_parts.append(levels[h][idx ^ 1])
        idx >>= 1
    return {
        "scheme": WOTS_SCHEME,
        "key_id": str(sk.get("key_id") or ""),
        "leaf_idx": leaf_idx,
        "r_hex": r_bytes.hex(),
        "wots_sig_b64": _b64u_encode(sig_bytes),
        "auth_path_b64": _b64u_encode(b"".join(auth_parts)),
    }


def wots_verify(pk: Dict[str, Any], msg_bytes: bytes, sig: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(pk, dict) or not isinstance(sig, dict):
        return {"valid": False, "reason": "INVALID_PAYLOAD_TYPE"}
    raw_leaf = sig.get("leaf_idx")
    if isinstance(raw_leaf, bool) or not isinstance(raw_leaf, int):
        return {"valid": False, "reason": "INVALID_LEAF_INDEX_TYPE"}
    try:
        pk_seed_hex = str(pk["pk_seed_hex"])
        pk_root_hex = str(pk["pk_root_hex"])
        r_hex = str(sig["r_hex"])
        pk_seed = bytes.fromhex(pk_seed_hex)
        pk_root = bytes.fromhex(pk_root_hex)
        r_bytes = bytes.fromhex(r_hex)
        if pk_seed_hex != pk_seed.hex() or pk_root_hex != pk_root.hex() or r_hex != r_bytes.hex():
            return {"valid": False, "reason": "NON_CANONICAL_HEX"}
        leaf_idx = raw_leaf
        sig_bytes = _b64u_decode(str(sig["wots_sig_b64"]))
        auth_bytes = _b64u_decode(str(sig["auth_path_b64"]))
    except Exception as exc:
        return {"valid": False, "reason": f"DECODE_ERROR:{exc}"}
    if (
        len(pk_seed) != WOTS_N
        or len(pk_root) != WOTS_N
        or len(r_bytes) != WOTS_N
        or not (0 <= leaf_idx < MERKLE_LEAVES)
        or len(sig_bytes) != WOTS_LEN * WOTS_N
        or len(auth_bytes) != MERKLE_HEIGHT * WOTS_N
    ):
        return {"valid": False, "reason": "INVALID_FIELD_DIMENSIONS"}
    msg_hash = shake256_bytes(msg_bytes, 32)
    m_dig = shake256_bytes(b"KPF432_MSG::" + r_bytes + pk_seed + pk_root + msg_hash, 32)
    digits = _msg_to_digits(m_dig)
    pk_chains = b"".join(
        _wots_chain(
            pk_seed,
            leaf_idx,
            c_idx,
            d,
            WOTS_W_MAX - d,
            sig_bytes[c_idx * WOTS_N : (c_idx + 1) * WOTS_N],
        )
        for c_idx, d in enumerate(digits)
    )
    cur = shake256_bytes(b"KPF432_L" + pk_seed + struct.pack("<H", leaf_idx) + pk_chains, WOTS_N)
    n_idx = leaf_idx
    for h in range(MERKLE_HEIGHT):
        sib = auth_bytes[h * WOTS_N : (h + 1) * WOTS_N]
        p_idx = n_idx >> 1
        cur = _merkle_node(pk_seed, h + 1, p_idx, cur, sib) if (n_idx & 1) == 0 else _merkle_node(pk_seed, h + 1, p_idx, sib, cur)
        n_idx = p_idx
    matched = _ct_equal(cur.hex(), pk_root.hex())
    return {"valid": matched, "reason": "VERIFIED" if matched else "MERKLE_ROOT_MISMATCH", "leaf_idx": leaf_idx}


# =============================================================================
# DUAL-ORTHOGONAL HYBRID SHIELD
# =============================================================================


def hybrid_keygen(seed_bytes: Optional[bytes] = None) -> Dict[str, Any]:
    master = bytes(seed_bytes) if seed_bytes else os.urandom(32)
    mlwe_kp = mlwe_keygen(shake256_bytes(b"KPF432_HYBRID_MLWE::" + master, 32))
    wots_kp = wots_keygen(shake256_bytes(b"KPF432_HYBRID_WOTS::" + master, 32))
    key_id = shake256_hex(f"{mlwe_kp['public_key']['key_id']}:{wots_kp['public_key']['key_id']}", 16)[:24]
    return {
        "public_key": {
            "suite_id": SUITE_ID,
            "dual_root_policy": "AND_BOTH_ORTHOGONAL_ROOTS",
            "key_id": key_id,
            "orthogonal_assumptions": [
                "STRUCTURED_MODULE_LWE_K4L4_NTT",
                "STATEFUL_HASH_TREE_WOTSP_MERKLE_H6",
            ],
            "mlwe": mlwe_kp["public_key"],
            "wots_merkle": wots_kp["public_key"],
        },
        "secret_key": {
            "suite_id": SUITE_ID,
            "key_id": key_id,
            "mlwe": mlwe_kp["secret_key"],
            "wots_merkle": wots_kp["secret_key"],
        },
    }


def hybrid_sign(secret_key: Dict[str, Any], message: Union[bytes, str]) -> Dict[str, Any]:
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    wots_sig = wots_sign(secret_key["wots_merkle"], msg_bytes)
    mlwe_sig = mlwe_sign(secret_key["mlwe"], msg_bytes)
    return {
        "suite_id": SUITE_ID,
        "dual_root_policy": "AND_BOTH_ORTHOGONAL_ROOTS",
        "key_id": str(secret_key.get("key_id") or ""),
        "message_shake256_hex": shake256_hex(msg_bytes, 32),
        "orthogonal_assumptions": [
            "STRUCTURED_MODULE_LWE_K4L4_NTT",
            "STATEFUL_HASH_TREE_WOTSP_MERKLE_H6",
        ],
        "mlwe_sig": mlwe_sig,
        "wots_merkle_sig": wots_sig,
    }


def hybrid_verify(public_key: Dict[str, Any], message: Union[bytes, str], signature: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(public_key, dict) or not isinstance(signature, dict):
        return {"valid": False, "reason": "INVALID_HYBRID_PAYLOAD"}
    if (
        not isinstance(public_key.get("mlwe"), dict)
        or not isinstance(public_key.get("wots_merkle"), dict)
        or not isinstance(signature.get("mlwe_sig"), dict)
        or not isinstance(signature.get("wots_merkle_sig"), dict)
    ):
        return {"valid": False, "reason": "MISSING_HYBRID_ROOT"}
    if signature.get("suite_id") is not None and str(signature.get("suite_id")) != SUITE_ID:
        return {
            "valid": False,
            "suite_id": SUITE_ID,
            "mlwe_valid": False,
            "wots_merkle_valid": False,
            "reason": "SUITE_ID_MISMATCH",
        }
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    expected_dig = shake256_hex(msg_bytes, 32)
    raw_sig_dig = signature.get("message_shake256_hex")
    if raw_sig_dig is None or raw_sig_dig == "":
        digest_ok = True
    elif not isinstance(raw_sig_dig, str) or len(raw_sig_dig) != 64 or any(c not in "0123456789abcdef" for c in raw_sig_dig):
        digest_ok = False
    else:
        digest_ok = _ct_equal(raw_sig_dig, expected_dig)
    mlwe_res = mlwe_verify(public_key["mlwe"], msg_bytes, signature["mlwe_sig"])
    wots_res = wots_verify(public_key["wots_merkle"], msg_bytes, signature["wots_merkle_sig"])
    mlwe_ok = bool(mlwe_res.get("valid")) and digest_ok
    wots_ok = bool(wots_res.get("valid")) and digest_ok
    both_ok = mlwe_ok and wots_ok
    reason = (
        "VERIFIED_DUAL_ORTHOGONAL"
        if both_ok
        else ("LATTICE_ROOT_FAILED" if wots_ok and not mlwe_ok else ("HASH_TREE_ROOT_FAILED" if mlwe_ok and not wots_ok else "BOTH_ROOTS_FAILED"))
    )
    return {
        "valid": both_ok,
        "suite_id": SUITE_ID,
        "mlwe_valid": mlwe_ok,
        "wots_merkle_valid": wots_ok,
        "reason": reason,
    }


# =============================================================================
# UNICODE / BIDI HYGIENE / STRAY-TOKEN GATE & CIRG DIVERSITY AUDITOR
# =============================================================================

_CODE_SUFFIXES = frozenset({
    ".py", ".rs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".kt",
    ".c", ".h", ".cpp", ".hpp", ".cs", ".rb", ".php", ".html", ".sh",
})
_CONFIG_SUFFIXES = frozenset({
    ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".env", ".avl",
})
_INFRA_SUFFIXES = frozenset({
    ".pem", ".crt", ".cer", ".key", ".pub", ".cnf", ".conf", ".nginx", ".hcl", ".tf",
})
_DOC_SUFFIXES = frozenset({".md", ".txt", ".rst", ".adoc"})
_MANIFEST_NAMES = frozenset({
    "package.json", "package-lock.json", "Cargo.toml", "Cargo.lock",
    "requirements.txt", "pyproject.toml", "go.mod", "pom.xml",
    "build.gradle", "Gemfile", "composer.json",
})
_INFRA_NAMES = frozenset({
    "sshd_config", "ssh_config", "authorized_keys", "known_hosts",
    "nginx.conf", "haproxy.cfg", "openssl.cnf", "Dockerfile",
    "docker-compose.yml", "docker-compose.yaml", "Caddyfile",
})
_SPECIAL_CODE_NAMES = frozenset({"Makefile", "Jenkinsfile"}) | _INFRA_NAMES
_PROOF_SUFFIXES = frozenset({".lean", ".v", ".thy", ".dfy", ".tla"})
_SCAN_SUFFIXES = _CODE_SUFFIXES | _CONFIG_SUFFIXES | _INFRA_SUFFIXES | _DOC_SUFFIXES | _PROOF_SUFFIXES
_IGNORE_DIRS = frozenset({".git", "__pycache__", "node_modules", "target", ".venv", "venv", "dist", "build"})

_BIDI_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069), (0x200E, 0x200F))
_ZERO_WIDTH_SET = frozenset({0x200B, 0x200C, 0x200D, 0x2060})
_KNOWN_STRAY_UI_TOKENS = frozenset({"\u6536\u8d77", "\u5c55\u5f00", "\u590d\u5236", "\u67e5\u770b"})

_CRYPTO_FAMILIES = {
    "CLASSICAL_ASYMMETRIC": (
        ("RSA", r"\bRSA(?:-\d{3,4}|_PKCS1|_PSS|_OAEP)?\b|node-rsa"),
        ("ECDSA", r"\bECDSA\b|\bsecp(?:256k1|256r1|384r1)\b|\bk256\b|\becrecover\b|\bschnorrkel\b"),
        ("PAIRING_ZK_CLASSICAL", r"\b(?:BN254|alt_bn128|BLS12[-_]?381|Jubjub|Groth16|Sapling)\b"),
        ("ECDH", r"\bECDHE?\b"),
        ("ED25519", r"\bEd25519\b|ed25519-dalek"),
        ("X25519", r"\bX25519\b"),
        ("JWT_CLASSICAL", r"\bjsonwebtoken\b|\bPyJWT\b"),
        ("GOST_ASYMMETRIC", r"\bGOST[\s_-]*R[\s_-]*34\.10\b|\bГОСТ[\s_-]*Р[\s_-]*34\.10\b"),
    ),
    "STRUCTURED_LATTICE_PQC": (
        ("MODULE_LWE", r"\bModule-?LWE\b|\bMLWE\b"),
        ("ML_KEM", r"\bML-?KEM(?:-\d+)?\b"),
        ("KYBER", r"\bKyber(?:512|768|1024)?\b|\bpqcrypto-kyber\b"),
        ("ML_DSA", r"\bML-?DSA(?:-\d+)?\b|\bpqcrypto-dilithium\b"),
        ("DILITHIUM", r"\bDilithium\d?\b"),
        ("FALCON", r"\bFalcon-?(?:512|1024)\b"),
        ("NTRU", r"\bNTRU(?:Prime)?\b"),
    ),
    "HASH_BASED_PQC": (
        ("WOTS_PLUS", r"\bWOTS\+?|\bWOTSP\b"),
        ("SLH_DSA", r"\bSLH-?DSA\b|\bpqcrypto-sphincsplus\b"),
        ("SPHINCS", r"\bSPHINCS\+?\b"),
        ("XMSS", r"\bXMSS(?:MT)?\b"),
        ("LMS_HSS", r"\bLMS-?SHA\b|\bHSS-LMS\b"),
        ("MERKLE_SIG", r"\bMERKLE[_-]?(?:SIG|VERIFY|TREE)\b|\bMerkle\s+Tree\b"),
        ("BONSAI_PQC", r"\bBonsai\b(?=.*(?:PQC|quantum|signature|Zcash|SPHINCS|hash))"),
        ("HASH_ZK_STARK", r"\b(?:Plonky3|Starky|WHIR|FRI[-_ ]STARK|Winterfell)\b"),
    ),
    "CODE_OR_UNSTRUCTURED_PQC": (
        ("MCELIECE", r"\b(?:Classic\s+)?McEliece\b"),
        ("HQC", r"\bHQC(?:-\d+)?\b"),
        ("BIKE", r"\bBIKE-?L\d\b"),
        ("FRODOKEM", r"\bFrodoKEM\b"),
    ),
    "QUANTUM_SAFE_SYMMETRIC": (
        ("AES_256_GCM", r"\bAES-?256(?:-?GCM)?\b|\bAES-?GCM\b"),
        ("CHACHA20", r"\bChaCha20(?:-?Poly1305)?\b"),
        ("SHA3_SHAKE", r"\bSHA-?3\b|\bSHAKE(?:128|256)\b|shake_256"),
        ("STREEBOG", r"\bStreebog\b|\bСтрибог\b|\bGOST[\s_-]*R[\s_-]*34\.11\b"),
        ("LIBOQS_CIRCL", r"\bliboqs\b|\bcircl\b|\bpycryptodome\b|\bcryptography\b"),
    ),
}

_CYCLONEDX_PRIMITIVE_MAP = {
    "RSA": "pke",
    "ECDSA": "signature",
    "ECDH": "key-agree",
    "ED25519": "signature",
    "X25519": "key-agree",
    "JWT_CLASSICAL": "signature",
    "PAIRING_ZK_CLASSICAL": "other",
    "GOST_ASYMMETRIC": "signature",
    "MODULE_LWE": "signature",
    "ML_KEM": "kem",
    "KYBER": "kem",
    "ML_DSA": "signature",
    "DILITHIUM": "signature",
    "FALCON": "signature",
    "NTRU": "kem",
    "WOTS_PLUS": "signature",
    "SLH_DSA": "signature",
    "SPHINCS": "signature",
    "XMSS": "signature",
    "LMS_HSS": "signature",
    "MERKLE_SIG": "signature",
    "BONSAI_PQC": "signature",
    "HASH_ZK_STARK": "other",
    "MCELIECE": "kem",
    "HQC": "kem",
    "BIKE": "kem",
    "FRODOKEM": "kem",
    "AES_256_GCM": "ae",
    "CHACHA20": "ae",
    "SHA3_SHAKE": "xof",
    "STREEBOG": "hash",
    "LIBOQS_CIRCL": "other",
}


def _classify_file_kind(fp: Path) -> str:
    suf = fp.suffix.lower()
    if suf in _PROOF_SUFFIXES:
        return "proof"
    if fp.name in _MANIFEST_NAMES:
        return "manifest"
    if suf in _DOC_SUFFIXES:
        return "docs"
    if fp.name in _INFRA_NAMES or suf in _INFRA_SUFFIXES:
        return "infra"
    if suf in _CONFIG_SUFFIXES:
        return "config"
    return "code"


def compute_finding_fingerprint(item: Dict[str, Any]) -> str:
    """Line-independent deterministic SHAKE256-128 fingerprint for ratchet baseline diffing."""
    canon = "|".join([
        str(item.get("file") or ""),
        str(item.get("rule_id") or ""),
        str(item.get("algorithm") or ""),
        str(item.get("category") or ""),
        str(item.get("detail") or ""),
    ])
    return shake256_hex(canon, 16)


# =============================================================================
# INFRASTRUCTURE PERIMETER SCANNER (ASN.1 DER X.509, OPENSSH, TLS, K8S, CI)
# =============================================================================

_X509_OID_MAP: Dict[str, Tuple[str, str, str]] = {
    "1.2.840.113549.1.1.1": ("RSA", "CLASSICAL_ASYMMETRIC", "rsaEncryption"),
    "1.2.840.113549.1.1.5": ("RSA_SHA1", "CLASSICAL_ASYMMETRIC", "sha1WithRSAEncryption"),
    "1.2.840.113549.1.1.11": ("RSA_SHA256", "CLASSICAL_ASYMMETRIC", "sha256WithRSAEncryption"),
    "1.2.840.113549.1.1.12": ("RSA_SHA384", "CLASSICAL_ASYMMETRIC", "sha384WithRSAEncryption"),
    "1.2.840.113549.1.1.13": ("RSA_SHA512", "CLASSICAL_ASYMMETRIC", "sha512WithRSAEncryption"),
    "1.2.840.10045.2.1": ("ECDSA", "CLASSICAL_ASYMMETRIC", "id-ecPublicKey"),
    "1.2.840.10045.3.1.7": ("ECDSA_P256", "CLASSICAL_ASYMMETRIC", "secp256r1"),
    "1.3.132.0.34": ("ECDSA_P384", "CLASSICAL_ASYMMETRIC", "secp384r1"),
    "1.3.132.0.35": ("ECDSA_P521", "CLASSICAL_ASYMMETRIC", "secp521r1"),
    "1.3.132.0.10": ("ECDSA_SECP256K1", "CLASSICAL_ASYMMETRIC", "secp256k1"),
    "1.3.101.112": ("ED25519", "CLASSICAL_ASYMMETRIC", "id-Ed25519"),
    "1.3.101.113": ("ED448", "CLASSICAL_ASYMMETRIC", "id-Ed448"),
    "2.16.840.1.101.3.4.3.17": ("ML_DSA", "STRUCTURED_LATTICE_PQC", "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ML_DSA", "STRUCTURED_LATTICE_PQC", "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ML_DSA", "STRUCTURED_LATTICE_PQC", "ML-DSA-87"),
}
for _slh_suffix in range(20, 32):
    _X509_OID_MAP[f"2.16.840.1.101.3.4.3.{_slh_suffix}"] = ("SLH_DSA", "HASH_BASED_PQC", f"SLH-DSA-{_slh_suffix}")

_PEM_CERT_RE = re.compile(r"-{5}BEGIN\s+CERTIFICATE-{5}(.*?)-{5}END\s+CERTIFICATE-{5}", re.S)
_PEM_PRIVKEY_RE = re.compile(r"-{5}BEGIN\s+(?:(RSA|EC|DSA|OPENSSH|ENCRYPTED)\s+)?PRIVATE\s+KEY-{5}")
_OPENSSH_PUB_RE = re.compile(
    r"^(?:\S+\s+)?(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|sk-ssh-ed25519@openssh\.com)\s+([A-Za-z0-9+/=]{16,})"
)


def _parse_der_tlv(data: bytes, offset: int) -> Tuple[int, int, int, int]:
    """Parse one ASN.1 DER TLV header and return (tag, val_start, val_end, next_offset)."""
    n = len(data)
    if offset < 0 or offset >= n:
        raise ValueError("DER EOF")
    tag = data[offset]
    idx = offset + 1
    if (tag & 0x1F) == 0x1F:
        tag_octets = 0
        while idx < n and (data[idx] & 0x80):
            tag_octets += 1
            if tag_octets > 8:
                raise ValueError("DER tag too long")
            idx += 1
        idx += 1
    if idx >= n:
        raise ValueError("DER truncated length")
    len_b = data[idx]
    idx += 1
    if len_b < 0x80:
        length = len_b
    elif len_b == 0x80:
        raise ValueError("DER indefinite length not allowed")
    else:
        num_octets = len_b & 0x7F
        if idx + num_octets > n or num_octets > 4:
            raise ValueError("DER invalid length octets")
        length = int.from_bytes(data[idx:idx + num_octets], "big")
        idx += num_octets
    val_end = idx + length
    if val_end > n:
        raise ValueError("DER value exceeds bounds")
    return tag, idx, val_end, val_end


def _decode_der_oid(raw: bytes) -> str:
    """Decode DER OBJECT IDENTIFIER value bytes into dotted decimal string."""
    if not raw or len(raw) > 128 or (raw[-1] & 0x80):
        return ""
    first = raw[0]
    arcs = [first // 40, first % 40] if first < 80 else [2, first - 80]
    val = 0
    arc_octets = 0
    for b in raw[1:]:
        arc_octets += 1
        if arc_octets > 16:
            return ""
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
            arc_octets = 0
    return ".".join(str(a) for a in arcs)


def _extract_rsa_modulus_bits(bitstring_val: bytes) -> Optional[int]:
    """Extract RSA modulus bit length from SubjectPublicKey BIT STRING content."""
    if len(bitstring_val) < 4:
        return None
    inner = bitstring_val[1:]  # skip unused_bits octet
    try:
        tag, vs, ve, _ = _parse_der_tlv(inner, 0)
        if tag != 0x30:
            return None
        m_tag, m_vs, m_ve, _ = _parse_der_tlv(inner, vs)
        if m_tag != 0x02 or m_vs >= m_ve:
            return None
        mod_bytes = inner[m_vs:m_ve].lstrip(b"\x00")
        return int.from_bytes(mod_bytes, "big").bit_length() if mod_bytes else None
    except ValueError:
        return None


def _walk_der_oids_and_rsa_bits(der: bytes) -> Dict[str, Any]:
    """Recursively inspect ASN.1 DER containers for crypto OIDs and RSA modulus sizes."""
    oids: List[str] = []
    rsa_bits: Optional[int] = None
    max_nodes = 2048
    visited = 0

    def _walk(buf: bytes, start: int, end: int, depth: int) -> None:
        nonlocal rsa_bits, visited
        if depth > 24 or visited >= max_nodes:
            return
        pos = start
        prev_was_rsa_alg = False
        while pos < end and visited < max_nodes:
            visited += 1
            try:
                tag, vs, ve, nxt = _parse_der_tlv(buf, pos)
            except ValueError:
                break
            if ve > end:
                break
            val = buf[vs:ve]
            if tag == 0x06:
                oid = _decode_der_oid(val)
                if oid and oid not in oids:
                    oids.append(oid)
            elif tag == 0x30:
                alg_oid = None
                try:
                    t0, s0, e0, _ = _parse_der_tlv(buf, vs)
                    if t0 == 0x06:
                        alg_oid = _decode_der_oid(buf[s0:e0])
                except ValueError:
                    alg_oid = None
                _walk(buf, vs, ve, depth + 1)
                prev_was_rsa_alg = (alg_oid == "1.2.840.113549.1.1.1")
                pos = nxt
                continue
            elif tag in (0x31,) or (tag & 0x20):
                _walk(buf, vs, ve, depth + 1)
            elif tag == 0x03 and len(val) >= 4:
                if prev_was_rsa_alg and rsa_bits is None:
                    bits = _extract_rsa_modulus_bits(val)
                    if bits:
                        rsa_bits = bits
                if val[0] == 0x00 and val[1] == 0x30:
                    _walk(val, 1, len(val), depth + 1)
            prev_was_rsa_alg = False
            pos = nxt

    _walk(der, 0, len(der), 0)
    return {"oids": oids, "rsa_bits": rsa_bits}


def inspect_pem_certificates(text: str, rel_path: str) -> List[Dict[str, Any]]:
    """Decode PEM X.509 certificates with pure-Python DER parsing and emit perimeter findings."""
    findings: List[Dict[str, Any]] = []
    for match in _PEM_CERT_RE.finditer(text):
        line_no = text[:match.start()].count("\n") + 1
        b64_body = "".join(match.group(1).split())
        if len(b64_body) < 16 or len(b64_body) > 131_072:
            continue
        try:
            der = base64.b64decode(b64_body, validate=False)
        except Exception:
            continue
        if len(der) < 12:
            continue
        info = _walk_der_oids_and_rsa_bits(der)
        oids = info["oids"]
        rsa_bits = info["rsa_bits"]
        matched = [_X509_OID_MAP[o] for o in oids if o in _X509_OID_MAP]
        if not matched:
            continue

        alg_names = [m[0] for m in matched]
        labels = [m[2] for m in matched]
        if "RSA_SHA1" in alg_names:
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "infra",
                "category": "X509_CERT_SHA1",
                "rule_id": "KPF-INFRA-X509-SHA1",
                "severity": "error",
                "family": "CLASSICAL_ASYMMETRIC",
                "algorithm": "RSA",
                "asset_type": "certificate",
                "detail": "sha1WithRSAEncryption",
                "message": f"X.509 certificate uses broken SHA-1 RSA signature ({rel_path}:{line_no})",
            })

        has_rsa = any(a.startswith("RSA") for a in alg_names)
        if has_rsa:
            weak_rsa = bool(rsa_bits is not None and rsa_bits < 2048)
            detail = f"RSA-{rsa_bits}" if rsa_bits else "RSA"
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "infra",
                "category": "X509_CERT_RSA",
                "rule_id": "KPF-INFRA-X509-RSA-WEAK" if weak_rsa else "KPF-INFRA-X509-RSA",
                "severity": "error" if weak_rsa else "warning",
                "family": "CLASSICAL_ASYMMETRIC",
                "algorithm": "RSA",
                "asset_type": "certificate",
                "detail": detail,
                "message": f"X.509 certificate public key/signature uses {detail} ({rel_path}:{line_no})",
            })

        has_ecdsa_p256 = ("1.2.840.10045.3.1.7" in oids)
        if has_ecdsa_p256:
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "infra",
                "category": "X509_CERT_ECDSA_P256_DEADLINE",
                "rule_id": "KPF-INFRA-X509-ECDSA-P256-MAR2027",
                "severity": "error",
                "family": "CLASSICAL_ASYMMETRIC",
                "algorithm": "ECDSA",
                "asset_type": "certificate",
                "detail": "ECDSA-P256 (secp256r1)",
                "message": (
                    f"X.509 certificate uses ECDSA P-256 (secp256r1), subject to Google Chrome "
                    f"March 15, 2027 CA distrust and Mozilla P-256 phase-out ({rel_path}:{line_no})"
                ),
            })

        ecc_items = [(a, lbl) for a, fam, lbl in matched if fam == "CLASSICAL_ASYMMETRIC" and not a.startswith("RSA")]
        if ecc_items and not has_rsa and not has_ecdsa_p256:
            algo_top, label_top = ecc_items[-1]
            norm_algo = "ED25519" if "ED25519" in algo_top or "ED448" in algo_top else "ECDSA"
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "infra",
                "category": "X509_CERT_ECC",
                "rule_id": "KPF-INFRA-X509-CLASSICAL-ECC",
                "severity": "warning",
                "family": "CLASSICAL_ASYMMETRIC",
                "algorithm": norm_algo,
                "asset_type": "certificate",
                "detail": label_top,
                "message": f"X.509 certificate uses classical ECC ({label_top}, Shor-exposed) ({rel_path}:{line_no})",
            })

        pqc_items = [(a, fam, lbl) for a, fam, lbl in matched if fam in ("STRUCTURED_LATTICE_PQC", "HASH_BASED_PQC")]
        for p_algo, p_fam, p_lbl in pqc_items:
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "infra",
                "category": "X509_CERT_PQC",
                "rule_id": "KPF-INFRA-X509-PQC-READY",
                "severity": "note",
                "family": p_fam,
                "algorithm": p_algo,
                "asset_type": "certificate",
                "detail": p_lbl,
                "message": f"X.509 PQC certificate OID detected: {p_lbl} ({rel_path}:{line_no})",
            })
    return findings


def inspect_openssh_pubkey_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse an OpenSSH public key line and extract exact RSA modulus size from wire format."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    m = _OPENSSH_PUB_RE.match(stripped)
    if not m:
        return None
    alg, b64_blob = m.group(1), m.group(2)
    try:
        raw = base64.b64decode(b64_blob, validate=False)
        if len(raw) < 8:
            return None
        kt_len = struct.unpack(">I", raw[0:4])[0]
        if kt_len <= 0 or 4 + kt_len > len(raw):
            return None
        wire_kt = raw[4:4 + kt_len].decode("ascii", errors="strict")
    except Exception:
        return None
    if wire_kt != alg:
        return None

    if alg == "ssh-rsa":
        rsa_bits = None
        off = 4 + kt_len
        if off + 4 <= len(raw):
            e_len = struct.unpack(">I", raw[off:off + 4])[0]
            off += 4 + e_len
            if off + 4 <= len(raw):
                n_len = struct.unpack(">I", raw[off:off + 4])[0]
                off += 4
                if n_len > 0 and off + n_len <= len(raw):
                    n_bytes = raw[off:off + n_len].lstrip(b"\x00")
                    rsa_bits = int.from_bytes(n_bytes, "big").bit_length() if n_bytes else None
        weak = bool(rsa_bits is not None and rsa_bits < 2048)
        detail = f"ssh-rsa-{rsa_bits}" if rsa_bits else "ssh-rsa"
        return {
            "rule_id": "KPF-INFRA-SSH-WEAK-KEY" if weak else "KPF-INFRA-SSH-RSA-KEY",
            "severity": "error" if weak else "warning",
            "category": "SSH_PUBLIC_KEY",
            "family": "CLASSICAL_ASYMMETRIC",
            "algorithm": "RSA",
            "asset_type": "related-crypto-material",
            "detail": detail,
            "message": f"OpenSSH key uses quantum-exposed {detail}",
        }
    if alg == "ssh-dss":
        return {
            "rule_id": "KPF-INFRA-SSH-WEAK-KEY",
            "severity": "error",
            "category": "SSH_PUBLIC_KEY",
            "family": "CLASSICAL_ASYMMETRIC",
            "algorithm": "RSA",
            "asset_type": "related-crypto-material",
            "detail": "ssh-dss",
            "message": "Deprecated OpenSSH DSA (ssh-dss) key detected",
        }
    if alg.startswith("ecdsa-"):
        return {
            "rule_id": "KPF-INFRA-SSH-ECC-KEY",
            "severity": "warning",
            "category": "SSH_PUBLIC_KEY",
            "family": "CLASSICAL_ASYMMETRIC",
            "algorithm": "ECDSA",
            "asset_type": "related-crypto-material",
            "detail": alg,
            "message": f"OpenSSH classical ECDSA key ({alg}) detected",
        }
    return {
        "rule_id": "KPF-INFRA-SSH-ECC-KEY",
        "severity": "warning",
        "category": "SSH_PUBLIC_KEY",
        "family": "CLASSICAL_ASYMMETRIC",
        "algorithm": "ED25519",
        "asset_type": "related-crypto-material",
        "detail": alg,
        "message": f"OpenSSH classical Ed25519 key ({alg}) detected",
    }


def scan_infrastructure_file(text: str, rel_path: str, file_kind: str) -> List[Dict[str, Any]]:
    """Scan TLS/SSH configs, PEM certificates, K8s cert-manager, and Dockerfiles."""
    if file_kind == "docs":
        return []
    findings: List[Dict[str, Any]] = []
    if "CERTIFICATE" in text:
        findings.extend(inspect_pem_certificates(text, rel_path))

    _INFRA_DIRECTIVE_EXTS = {
        ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
        ".yml", ".yaml", ".conf", ".cfg", ".ini", ".tf", ".hcl", ".toml",
    }
    _rel_p = Path(rel_path)
    _is_infra_surface = (
        file_kind in {"infra", "manifest"}
        or _rel_p.suffix.lower() in _INFRA_DIRECTIVE_EXTS
        or _rel_p.name in {
            "nginx.conf", "sshd_config", "ssh_config", "authorized_keys",
            "Dockerfile", "Makefile", "Jenkinsfile", "Vagrantfile",
        }
        or _rel_p.name.startswith("Dockerfile.")
    )

    lines = text.splitlines()
    in_k8s_privkey_block = False
    k8s_privkey_indent = 0
    k8s_privkey_alg = ""
    k8s_privkey_size: Optional[int] = None
    k8s_privkey_p256_emitted = False
    k8s_cert_context = ("kind: Certificate" in text) or ("cert-manager.io" in text)

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        if _PEM_PRIVKEY_RE.search(stripped):
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "infra",
                "category": "PRIVATE_KEY_COMMITTED",
                "rule_id": "KPF-INFRA-PRIVATE-KEY-EXPOSED",
                "severity": "error",
                "family": "CLASSICAL_ASYMMETRIC",
                "algorithm": "RSA",
                "asset_type": "related-crypto-material",
                "detail": "PEM_PRIVATE_KEY",
                "message": f"Committed PEM private key header detected in {rel_path}:{line_no}",
            })
            continue

        if not _is_infra_surface:
            continue

        if stripped.startswith("#"):
            continue

        ssh_key = inspect_openssh_pubkey_line(stripped)
        if ssh_key is not None:
            ssh_key["file"] = rel_path
            ssh_key["line"] = line_no
            ssh_key["layer"] = "infra"
            ssh_key["message"] = f"{ssh_key['message']} ({rel_path}:{line_no})"
            findings.append(ssh_key)
            continue

        # sshd_config / ssh_config directives
        m_kex = re.match(r"^(?:KexAlgorithms)\s+(.+)$", stripped, re.I)
        if m_kex:
            val = m_kex.group(1)
            if re.search(r"mlkem768x25519|sntrup761x25519", val, re.I):
                algo_hit = "ML_KEM" if "mlkem768" in val.lower() else "NTRU"
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "SSH_KEX", "rule_id": "KPF-INFRA-SSH-HYBRID-KEX",
                    "severity": "note", "family": "STRUCTURED_LATTICE_PQC",
                    "algorithm": algo_hit, "asset_type": "protocol", "detail": "SSH_HYBRID_PQC_KEX",
                    "message": f"Hybrid PQC SSH KexAlgorithms enabled ({rel_path}:{line_no})",
                })
            elif re.search(r"diffie-hellman-group(?:1|14)-sha1\b", val, re.I):
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "SSH_KEX", "rule_id": "KPF-INFRA-SSH-WEAK-KEX",
                    "severity": "error", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "ECDH", "asset_type": "protocol", "detail": "SSH_DH_SHA1",
                    "message": f"Broken SHA-1 SSH KexAlgorithms in {rel_path}:{line_no}",
                })
            else:
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "SSH_KEX", "rule_id": "KPF-INFRA-SSH-CLASSICAL-KEX",
                    "severity": "warning", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "ECDH", "asset_type": "protocol", "detail": "SSH_CLASSICAL_KEX",
                    "message": f"SSH KexAlgorithms lacks PQC hybrid group (mlkem768x25519) in {rel_path}:{line_no}",
                })

        m_ssh_pub = re.match(r"^(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes)\s+(.+)$", stripped, re.I)
        if m_ssh_pub and re.search(r"\bssh-(?:rsa|dss)\b", m_ssh_pub.group(1), re.I):
            is_dss = "ssh-dss" in m_ssh_pub.group(1).lower()
            findings.append({
                "file": rel_path, "line": line_no, "layer": "infra",
                "category": "SSH_POLICY", "rule_id": "KPF-INFRA-SSH-LEGACY-RSA",
                "severity": "error" if is_dss else "warning",
                "family": "CLASSICAL_ASYMMETRIC", "algorithm": "RSA",
                "asset_type": "protocol", "detail": "ssh-dss" if is_dss else "ssh-rsa",
                "message": f"Legacy SSH host/pubkey algorithm allowed in {rel_path}:{line_no}",
            })

        # TLS / Nginx / HAProxy / OpenSSL protocol & curve checks
        if re.search(r"\b(?:ssl_protocols|MinProtocol|ssl-default-bind-options)\b", stripped, re.I):
            if re.search(r"\bTLSv1(?:\.0)?(?!\.\d)\b|\bTLSv1\.1\b|\bSSLv[23]\b", stripped, re.I):
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "TLS_PROTOCOL", "rule_id": "KPF-INFRA-TLS-LEGACY-PROTOCOL",
                    "severity": "error", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "RSA", "asset_type": "protocol", "detail": "LEGACY_TLS_LT_1.2",
                    "message": f"Deprecated TLS (< 1.2) or SSL protocol enabled in {rel_path}:{line_no}",
                })
            elif re.search(r"\bTLSv1\.2\b", stripped, re.I) and not re.search(r"\bTLSv1\.3\b", stripped, re.I):
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "TLS_PROTOCOL", "rule_id": "KPF-INFRA-TLS12-ONLY",
                    "severity": "warning", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "ECDH", "asset_type": "protocol", "detail": "TLSv1.2_WITHOUT_1.3",
                    "message": f"TLS 1.2 configured without TLS 1.3 (required for hybrid PQC KEX) in {rel_path}:{line_no}",
                })

        if re.search(r"\b(?:ssl_ecdh_curve|Groups|ssl-default-bind-curves)\b", stripped, re.I):
            if re.search(r"X25519MLKEM(?:768|1024)|SecP\d+r1MLKEM(?:768|1024)|X25519Kyber768", stripped, re.I):
                algo_hit = "ML_KEM" if "MLKEM" in stripped.upper() else "KYBER"
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "TLS_GROUPS", "rule_id": "KPF-INFRA-TLS-HYBRID-PQC-GROUP",
                    "severity": "note", "family": "STRUCTURED_LATTICE_PQC",
                    "algorithm": algo_hit, "asset_type": "protocol", "detail": "TLS_HYBRID_PQC_GROUP",
                    "message": f"Hybrid PQC TLS KEM group configured in {rel_path}:{line_no}",
                })
            elif re.search(r"\b(?:prime256v1|secp256r1)\b", stripped, re.I):
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "ECDSA_P256_CONFIG", "rule_id": "KPF-INFRA-CONFIG-ECDSA-P256-MAR2027",
                    "severity": "error", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "ECDSA", "asset_type": "certificate", "detail": "ECDSA-P256-MAR2027",
                    "message": (
                        f"TLS config references ECDSA P-256 (prime256v1/secp256r1) without hybrid PQC "
                        f"(Chrome March 15, 2027 / Mozilla transition target) in {rel_path}:{line_no}"
                    ),
                })
            elif re.search(r"\b(?:secp\d+r1|X25519|X448)\b", stripped, re.I):
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "TLS_GROUPS", "rule_id": "KPF-INFRA-TLS-CLASSICAL-GROUPS",
                    "severity": "warning", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "X25519" if "x25519" in stripped.lower() else "ECDH",
                    "asset_type": "protocol", "detail": "TLS_CLASSICAL_ECDH_ONLY",
                    "message": f"TLS key exchange groups lack hybrid PQC (e.g. X25519MLKEM768) in {rel_path}:{line_no}",
                })

        if re.search(r"\b(?:ssl_ciphers|CipherString|Ciphersuites)\b", stripped, re.I):
            if re.search(r"\b(?:RC4|3DES|DES-CBC|EXP|EXPORT|NULL|eNULL|aNULL|MD5)\b", stripped, re.I):
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "TLS_CIPHER", "rule_id": "KPF-INFRA-TLS-WEAK-CIPHER",
                    "severity": "error", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "RSA", "asset_type": "protocol", "detail": "WEAK_TLS_CIPHER",
                    "message": f"Weak/broken TLS cipher family detected in {rel_path}:{line_no}",
                })

        # Kubernetes cert-manager YAML privateKey block tracking
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if k8s_cert_context and re.match(r"^privateKey\s*:\s*$", stripped):
            in_k8s_privkey_block = True
            k8s_privkey_indent = indent
            k8s_privkey_alg = ""
            k8s_privkey_size = None
            k8s_privkey_p256_emitted = False
            continue
        if in_k8s_privkey_block and indent <= k8s_privkey_indent:
            in_k8s_privkey_block = False
        if in_k8s_privkey_block:
            m_k8s_alg = re.match(r"^algorithm\s*:\s*(RSA|ECDSA)\b", stripped, re.I)
            if m_k8s_alg:
                k_alg = m_k8s_alg.group(1).upper()
                k8s_privkey_alg = k_alg
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "K8S_CERTMANAGER", "rule_id": "KPF-INFRA-K8S-CERTMANAGER-CLASSICAL",
                    "severity": "warning", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": k_alg, "asset_type": "certificate", "detail": f"cert-manager-{k_alg}",
                    "message": f"cert-manager Certificate uses classical {k_alg} key ({rel_path}:{line_no})",
                })
            m_k8s_sz = re.match(r"^size\s*:\s*(\d+)\b", stripped, re.I)
            if m_k8s_sz:
                k8s_privkey_size = int(m_k8s_sz.group(1))
            if k8s_privkey_alg == "ECDSA" and k8s_privkey_size == 256 and not k8s_privkey_p256_emitted:
                k8s_privkey_p256_emitted = True
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "ECDSA_P256_CONFIG", "rule_id": "KPF-INFRA-CONFIG-ECDSA-P256-MAR2027",
                    "severity": "error", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "ECDSA", "asset_type": "certificate", "detail": "ECDSA-P256-MAR2027",
                    "message": f"cert-manager Certificate specifies ECDSA P-256 (size: 256; Chrome March 15, 2027 / Mozilla target) ({rel_path}:{line_no})",
                })

        # OpenSSL ECDSA P-256 generation commands
        if re.search(r"\bopenssl\s+(?:ecparam|genpkey)\b[^\n]*(?:prime256v1|secp256r1|\bP-?256\b)", stripped, re.I):
            findings.append({
                "file": rel_path, "line": line_no, "layer": "infra",
                "category": "ECDSA_P256_CONFIG", "rule_id": "KPF-INFRA-CONFIG-ECDSA-P256-MAR2027",
                "severity": "error", "family": "CLASSICAL_ASYMMETRIC",
                "algorithm": "ECDSA", "asset_type": "certificate", "detail": "ECDSA-P256-MAR2027",
                "message": f"OpenSSL ECDSA P-256 (prime256v1/secp256r1) key generation detected (Chrome March 15, 2027 / Mozilla target) in {rel_path}:{line_no}",
            })

        # Dockerfile / shell keygen commands
        if re.search(r"\bopenssl\s+(?:genrsa|dsaparam)\b|\bssh-keygen\s+[^\n]*-t\s+(?:rsa|dsa)\b", stripped, re.I):
            findings.append({
                "file": rel_path, "line": line_no, "layer": "infra",
                "category": "KEYGEN_SCRIPT", "rule_id": "KPF-INFRA-KEYGEN-CLASSICAL",
                "severity": "warning", "family": "CLASSICAL_ASYMMETRIC",
                "algorithm": "RSA", "asset_type": "related-crypto-material", "detail": "CLASSICAL_KEYGEN_CMD",
                "message": f"Classical RSA/DSA key generation command in {rel_path}:{line_no}",
            })

        # Legacy OpenSSL (< 3.5) version pinning (3.5+ needed for native ML-KEM/ML-DSA/SLH-DSA & X25519MLKEM768)
        m_ossl = re.search(r"\bopenssl(?:[-=\s]+|==|>=|~=)(1\.\d+(?:\.\d+)?|3\.[0-4](?:\.\d+)?)\b", stripped, re.I)
        if m_ossl:
            ver_str = m_ossl.group(1)
            findings.append({
                "file": rel_path, "line": line_no, "layer": "infra",
                "category": "OPENSSL_VERSION", "rule_id": "KPF-INFRA-OPENSSL-PRE-35",
                "severity": "warning", "family": "CLASSICAL_ASYMMETRIC",
                "algorithm": "ECDH", "asset_type": "protocol", "detail": f"openssl-{ver_str}",
                "message": f"OpenSSL {ver_str} (< 3.5) lacks native ML-KEM/ML-DSA PQC support ({rel_path}:{line_no})",
            })

    # WireGuard config check ([Interface] + [Peer] blocks: PresharedKey adds post-quantum symmetric protection)
    if "[Interface]" in text and "[Peer]" in text:
        peer_blocks: List[Tuple[int, bool]] = []
        cur_peer_line: Optional[int] = None
        cur_has_psk = False
        for ln_no, ln_raw in enumerate(lines, start=1):
            st = ln_raw.strip()
            if not st or st.startswith("#") or st.startswith(";"):
                continue
            if st.startswith("["):
                if cur_peer_line is not None:
                    peer_blocks.append((cur_peer_line, cur_has_psk))
                    cur_peer_line = None
                if st.lower() == "[peer]":
                    cur_peer_line = ln_no
                    cur_has_psk = False
            elif cur_peer_line is not None and re.match(r"^PresharedKey\s*=\s*\S+", st, re.I):
                cur_has_psk = True
        if cur_peer_line is not None:
            peer_blocks.append((cur_peer_line, cur_has_psk))
        for p_line, has_psk in peer_blocks:
            if has_psk:
                findings.append({
                    "file": rel_path, "line": p_line, "layer": "infra",
                    "category": "WIREGUARD", "rule_id": "KPF-INFRA-WIREGUARD-PSK-PRESENT",
                    "severity": "note", "family": "QUANTUM_SAFE_SYMMETRIC",
                    "algorithm": "CHACHA20", "asset_type": "protocol", "detail": "WIREGUARD_PSK",
                    "message": f"WireGuard peer uses 256-bit PresharedKey quantum-safe symmetric mixing ({rel_path}:{p_line})",
                })
            else:
                findings.append({
                    "file": rel_path, "line": p_line, "layer": "infra",
                    "category": "WIREGUARD", "rule_id": "KPF-INFRA-WIREGUARD-NO-PSK",
                    "severity": "warning", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": "X25519", "asset_type": "protocol", "detail": "WIREGUARD_NO_PSK",
                    "message": f"WireGuard peer relies on Curve25519 alone without PresharedKey ({rel_path}:{p_line})",
                })

    return findings


def scan_formal_proof_hygiene(text: str, rel_path: str) -> List[Dict[str, Any]]:
    """Audit Lean/Coq/Isabelle/Dafny/TLA+ formal proofs for unproven holes, axioms, and trust-kernel bypasses."""
    findings: List[Dict[str, Any]] = []
    suf = Path(rel_path).suffix.lower()
    hole_re = re.compile(r"\bsorry\b|\b(?:Admitted|admit)\s*\.|\boops\b|assume\s*\{\s*:axiom\s*\}")
    bypass_re = re.compile(r"@\[[^\]]*\bimplemented_by\b|\bunsafe\s+(?:def|axiom|theorem|opaque)\b|\bnative_decide\b|\bsorryAx\b|\blcProof\b")
    axiom_re = re.compile(r"^\s*(?:axiom|Axiom|Parameter|axiomatization)\s+[A-Za-z_]\w*")

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        code_line = raw_line
        if suf in (".lean", ".tla"):
            code_line = code_line.split("--", 1)[0]
        elif suf == ".dfy":
            code_line = code_line.split("//", 1)[0]
        code_line = re.sub(r"/-.*?-/", "", code_line)
        code_line = re.sub(r"\(\*.*?\*\)", "", code_line)
        stripped = code_line.strip()
        if not stripped:
            continue

        if hole_re.search(stripped):
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "proof",
                "category": "UNPROVEN_HOLE",
                "rule_id": "KPF-PROOF-UNPROVEN-HOLE",
                "severity": "error",
                "detail": stripped[:80],
                "message": f"Unproven formal proof hole (sorry/Admitted/oops/assume) in {rel_path}:{line_no}",
            })
        if bypass_re.search(stripped):
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "proof",
                "category": "KERNEL_BYPASS",
                "rule_id": "KPF-PROOF-KERNEL-BYPASS",
                "severity": "error",
                "detail": stripped[:80],
                "message": f"Formal proof trust-kernel bypass (implemented_by/unsafe/native_decide/sorryAx) in {rel_path}:{line_no}",
            })
        if axiom_re.match(stripped):
            findings.append({
                "file": rel_path,
                "line": line_no,
                "layer": "proof",
                "category": "CUSTOM_AXIOM",
                "rule_id": "KPF-PROOF-CUSTOM-AXIOM",
                "severity": "warning",
                "detail": stripped[:80],
                "message": f"Custom unproven axiom or parameter declaration in {rel_path}:{line_no}; audit soundness assumptions",
            })

    return findings


def _is_bidi_cp(cp: int) -> bool:
    return any(lo <= cp <= hi for lo, hi in _BIDI_RANGES)


def _is_cjk_cp(cp: int) -> bool:
    return (0x4E00 <= cp <= 0x9FFF) or (0x3000 <= cp <= 0x303F)


def scan_text_unicode_hygiene(
    text: str,
    rel_path: str,
    file_kind: str,
    *,
    allow_cjk: bool = False,
) -> List[Dict[str, Any]]:
    """Detect CVE-2021-42574 BiDi overrides, invisible zero-width chars, and stray CJK UI tokens."""
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()
    for line_idx, line_str in enumerate(lines, start=1):
        col = 0
        n = len(line_str)
        while col < n:
            ch = line_str[col]
            cp = ord(ch)
            is_bom_mid = cp == 0xFEFF and not (line_idx == 1 and col == 0)
            if _is_bidi_cp(cp):
                findings.append({
                    "file": rel_path,
                    "line": line_idx,
                    "col": col + 1,
                    "file_kind": file_kind,
                    "rule_id": "KPF-HYGIENE-BIDI-OVERRIDE",
                    "severity": "error",
                    "category": "BIDI_OVERRIDE",
                    "codepoint": f"U+{cp:04X}",
                    "token": f"U+{cp:04X}",
                    "message": f"CVE-2021-42574 BiDi control character U+{cp:04X} detected",
                })
                col += 1
            elif cp in _ZERO_WIDTH_SET or is_bom_mid:
                findings.append({
                    "file": rel_path,
                    "line": line_idx,
                    "col": col + 1,
                    "file_kind": file_kind,
                    "rule_id": "KPF-HYGIENE-ZERO-WIDTH",
                    "severity": "warning",
                    "category": "ZERO_WIDTH",
                    "codepoint": f"U+{cp:04X}",
                    "token": f"U+{cp:04X}",
                    "message": f"Invisible zero-width formatting character U+{cp:04X} detected",
                })
                col += 1
            elif not allow_cjk and _is_cjk_cp(cp):
                start_col = col
                chars = [ch]
                col += 1
                while col < n and _is_cjk_cp(ord(line_str[col])):
                    chars.append(line_str[col])
                    col += 1
                tok = "".join(chars)
                cps = " ".join(f"U+{ord(c):04X}" for c in chars[:8])
                cat = "STRAY_CJK_UI_TOKEN" if tok in _KNOWN_STRAY_UI_TOKENS else "UNEXPECTED_CJK_TOKEN"
                findings.append({
                    "file": rel_path,
                    "line": line_idx,
                    "col": start_col + 1,
                    "file_kind": file_kind,
                    "rule_id": "KPF-HYGIENE-STRAY-SCRIPT-TOKEN",
                    "severity": "warning",
                    "category": cat,
                    "codepoint": cps,
                    "token": tok[:32],
                    "message": f"Stray non-ASCII script token ({cat}, {cps}) detected in {file_kind}",
                })
            else:
                col += 1
    return findings


def _compute_posture(hits: Dict[str, Dict[str, List[str]]]) -> Tuple[float, str, bool, bool, bool]:
    has_classical = bool(hits["CLASSICAL_ASYMMETRIC"])
    has_lattice = bool(hits["STRUCTURED_LATTICE_PQC"])
    has_hash = bool(hits["HASH_BASED_PQC"])
    has_code = bool(hits["CODE_OR_UNSTRUCTURED_PQC"])
    has_sym = bool(hits["QUANTUM_SAFE_SYMMETRIC"])

    pqc_count = int(has_lattice) + int(has_hash) + int(has_code)
    lattice_monoculture = has_lattice and not (has_hash or has_code)
    classical_only = has_classical and pqc_count == 0
    polyphonic_ready = (has_lattice and has_hash) or pqc_count >= 2

    score = 20.0 if has_sym else 0.0
    if has_lattice:
        score += 30.0
    if has_hash:
        score += 35.0
    if has_code:
        score += 15.0
    if polyphonic_ready and has_sym:
        score = min(100.0, score + 15.0)
    if classical_only:
        score = min(score, 25.0)
    elif has_classical and not polyphonic_ready:
        score = max(0.0, score - 15.0)
    if lattice_monoculture:
        score = min(score, 55.0)
    score = round(min(100.0, max(0.0, score)), 2)

    if polyphonic_ready and not has_classical:
        posture = "POLYPHONIC_MULTI_BASIS_READY"
    elif polyphonic_ready and has_classical:
        posture = "HYBRID_TRANSITION_PARTIAL"
    elif lattice_monoculture:
        posture = "LATTICE_MONOCULTURE_RISK"
    elif classical_only:
        posture = "CLASSICAL_ONLY_QUANTUM_EXPOSED"
    elif has_hash or has_code:
        posture = "SINGLE_NON_LATTICE_PQC"
    else:
        posture = "SYMMETRIC_OR_NON_CRYPTO"

    return score, posture, lattice_monoculture, classical_only, polyphonic_ready


def audit_directory_diversity(
    target_dir: Union[str, Path],
    *,
    max_files: int = 500,
    allow_cjk: bool = False,
) -> Dict[str, Any]:
    root = Path(target_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {root}")

    active_hits: Dict[str, Dict[str, List[str]]] = {fam: {} for fam in _CRYPTO_FAMILIES}
    doc_hits: Dict[str, Dict[str, List[str]]] = {fam: {} for fam in _CRYPTO_FAMILIES}
    line_findings: List[Dict[str, Any]] = []
    infra_findings: List[Dict[str, Any]] = []
    hygiene_findings: List[Dict[str, Any]] = []
    proof_findings: List[Dict[str, Any]] = []
    scanned = 0
    infra_files_scanned = 0
    proof_files_scanned = 0
    crypto_files = 0
    compiled_pats = {
        fam: [(label, re.compile(rx, re.IGNORECASE)) for label, rx in pats]
        for fam, pats in _CRYPTO_FAMILIES.items()
    }

    for cur_root, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORE_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            if scanned >= max_files:
                break
            fp = Path(cur_root) / fname
            if (
                fp.suffix.lower() not in _SCAN_SUFFIXES
                and fp.name not in _MANIFEST_NAMES
                and fp.name not in _SPECIAL_CODE_NAMES
            ):
                continue
            try:
                if fp.stat().st_size > 512_000:
                    continue
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            if fp.suffix.lower() in {".json", ".sarif"}:
                head = text[:800]
                if (
                    '"kpf432-ratchet-baseline-v1"' in head
                    or '"KPF-432 CIRG Diversity & Hygiene Auditor' in head
                    or ('"bomFormat": "CycloneDX"' in head and '"kpf432-pqc-shield"' in head)
                    or ('"tool"' in head and '"KPF-432 CIRG Diversity' in text[:2500])
                ):
                    continue

            scanned += 1
            rel = str(fp.relative_to(root)).replace("\\", "/")
            fkind = _classify_file_kind(fp)
            if fkind == "infra":
                infra_files_scanned += 1
            elif fkind == "proof":
                proof_files_scanned += 1
                pf = scan_formal_proof_hygiene(text, rel)
                if pf:
                    for p_item in pf:
                        p_item["fingerprint"] = compute_finding_fingerprint(p_item)
                    proof_findings.extend(pf)
            bucket = doc_hits if fkind == "docs" else active_hits

            hyg = scan_text_unicode_hygiene(text, rel, fkind, allow_cjk=allow_cjk)
            if hyg:
                for h_item in hyg:
                    h_item["fingerprint"] = compute_finding_fingerprint(h_item)
                hygiene_findings.extend(hyg)

            matched_file = False
            inf = scan_infrastructure_file(text, rel, fkind)
            if inf:
                matched_file = True
                for i_item in inf:
                    i_item["fingerprint"] = compute_finding_fingerprint(i_item)
                    fam = str(i_item.get("family") or "")
                    alg = str(i_item.get("algorithm") or "")
                    if fam in bucket and alg:
                        bucket[fam].setdefault(alg, [])
                        if rel not in bucket[fam][alg]:
                            bucket[fam][alg].append(rel)
                infra_findings.extend(inf)

            per_file_hits = 0
            for line_no, line_str in enumerate(text.splitlines(), start=1):
                for fam, pats in compiled_pats.items():
                    for label, cre in pats:
                        if cre.search(line_str):
                            matched_file = True
                            bucket[fam].setdefault(label, [])
                            if rel not in bucket[fam][label]:
                                bucket[fam][label].append(rel)
                            if len(line_findings) < 250 and per_file_hits < 12:
                                lf_item = {
                                    "file": rel,
                                    "line": line_no,
                                    "file_kind": fkind,
                                    "family": fam,
                                    "algorithm": label,
                                    "rule_id": f"KPF-{fam}-{label}",
                                    "snippet": line_str.strip()[:120],
                                }
                                lf_item["fingerprint"] = compute_finding_fingerprint(lf_item)
                                line_findings.append(lf_item)
                                per_file_hits += 1
            if matched_file:
                crypto_files += 1
        if scanned >= max_files:
            break

    active_any = any(bool(v) for v in active_hits.values())
    doc_any = any(bool(v) for v in doc_hits.values())
    eval_hits = active_hits if active_any else (doc_hits if doc_any else active_hits)
    scoring_basis = "code_and_manifests" if active_any else ("docs_only_fallback" if doc_any else "none")
    score, posture, lattice_monoculture, classical_only, polyphonic_ready = _compute_posture(eval_hits)

    hygiene_errors = sum(1 for item in hygiene_findings if item["severity"] == "error")
    hygiene_warnings = sum(1 for item in hygiene_findings if item["severity"] == "warning")
    infra_critical = sum(1 for item in infra_findings if item["severity"] == "error")
    infra_warnings = sum(1 for item in infra_findings if item["severity"] == "warning")

    report: Dict[str, Any] = {
        "auditor": f"KPF-432 CIRG Diversity & Hygiene Auditor (v{VERSION})",
        "target": str(root.name),
        "scoring_basis": scoring_basis,
        "files_scanned": scanned,
        "crypto_files_detected": crypto_files,
        "diversity_score": score,
        "posture": posture,
        "lattice_monoculture_risk": lattice_monoculture,
        "classical_exposure_risk": classical_only,
        "polyphonic_hybrid_ready": polyphonic_ready,
        "families": {
            fam: {
                "detected": bool(items),
                "algorithms": {k: len(v) for k, v in sorted(items.items())},
                "files": {k: sorted(v)[:20] for k, v in sorted(items.items())},
            }
            for fam, items in eval_hits.items()
        },
        "doc_mentions": {
            fam: {k: sorted(v)[:10] for k, v in sorted(items.items())}
            for fam, items in doc_hits.items()
            if items
        },
        "infrastructure": {
            "infra_files_scanned": infra_files_scanned,
            "findings_count": len(infra_findings),
            "critical_count": infra_critical,
            "warning_count": infra_warnings,
            "hybrid_pqc_kex_detected": any(
                x.get("rule_id") in {"KPF-INFRA-TLS-HYBRID-PQC-GROUP", "KPF-INFRA-SSH-HYBRID-KEX"}
                for x in infra_findings
            ),
            "pqc_certificates_detected": any(
                x.get("rule_id") == "KPF-INFRA-X509-PQC-READY"
                for x in infra_findings
            ),
            "findings": infra_findings[:250],
        },
        "findings": line_findings,
        "hygiene": {
            "clean": len(hygiene_findings) == 0,
            "error_count": hygiene_errors,
            "warning_count": hygiene_warnings,
            "allow_cjk": allow_cjk,
            "findings": hygiene_findings[:200],
        },
        "formal_proof_hygiene": {
            "proof_files_scanned": proof_files_scanned,
            "holes_count": sum(1 for item in proof_findings if item.get("rule_id") == "KPF-PROOF-UNPROVEN-HOLE"),
            "kernel_bypasses_count": sum(1 for item in proof_findings if item.get("rule_id") == "KPF-PROOF-KERNEL-BYPASS"),
            "custom_axioms_count": sum(1 for item in proof_findings if item.get("rule_id") == "KPF-PROOF-CUSTOM-AXIOM"),
            "clean": len(proof_findings) == 0,
            "findings": proof_findings[:200],
        },
        "provenance": audit_provenance_and_license_integrity(root),
        "claim_hygiene": (
            evaluate_claim_and_news_hygiene(
                (root / "README.md").read_text(encoding="utf-8", errors="ignore"),
                source_label="README.md",
            )
            if (root / "README.md").exists()
            else evaluate_claim_and_news_hygiene(
                "NIST ML-KEM ML-DSA SLH-DSA TLSv1.3 baseline caveat: reference repository without README",
                source_label="default",
            )
        ),
    }
    report["migration"] = evaluate_migration_policy(report, mode="observe")
    return report


def audit_provenance_and_license_integrity(root_dir: Union[str, Path]) -> Dict[str, Any]:
    """Audit repository authorship attribution, license metadata consistency, and integrity anchors."""
    root = Path(root_dir).resolve()
    findings: List[Dict[str, Any]] = []
    score = 35.0

    license_candidates = [root / n for n in ("LICENSE.md", "LICENSE", "LICENSE.txt", "COPYING") if (root / n).is_file()]
    has_license_file = len(license_candidates) > 0
    license_text = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in license_candidates)
    if has_license_file:
        score += 25.0
    else:
        findings.append({
            "rule_id": "KPF-PROV-MISSING-LICENSE",
            "severity": "warning",
            "file": str(root.name),
            "detail": "missing_license_file",
            "message": "No LICENSE / LICENSE.md file found in repository root.",
        })

    manifest_candidates = [
        root / n
        for n in ("CITATION.cff", "pyproject.toml", "package.json", "Cargo.toml", "SECURITY.md", "README.md")
        if (root / n).is_file()
    ]
    combined_meta = license_text + "\n" + "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in manifest_candidates)
    has_attribution = bool(re.search(r"\b(copyright|author|authors|holder|attribution|omnisavalon)\b", combined_meta, re.IGNORECASE))
    if has_attribution:
        score += 20.0
    else:
        findings.append({
            "rule_id": "KPF-PROV-MISSING-ATTRIBUTION",
            "severity": "warning",
            "file": str(root.name),
            "detail": "missing_author_attribution",
            "message": "No explicit author/copyright attribution found across license or manifests.",
        })

    sig_or_anchor_files = list(root.glob("*.sig.json")) + list(root.glob("*SHA256*"))
    has_citation_or_anchor = bool(
        (root / "CITATION.cff").is_file()
        or (root / "SECURITY.md").is_file()
        or len(sig_or_anchor_files) > 0
    )
    if has_citation_or_anchor:
        score += 20.0
    else:
        findings.append({
            "rule_id": "KPF-PROV-NO-INTEGRITY-ANCHOR",
            "severity": "info",
            "file": str(root.name),
            "detail": "missing_citation_or_security_anchor",
            "message": "No CITATION.cff, SECURITY.md, or signed release checksum anchor present.",
        })

    lic_declares_dual_or_commercial = bool(
        has_license_file
        and re.search(r"\b(dual[- ]license|dual[- ]shield|commercial\b.{0,40}\brequires|proprietary|agpl)\b", license_text, re.IGNORECASE | re.DOTALL)
    )
    meta_files = [root / n for n in ("pyproject.toml", "CITATION.cff", "package.json") if (root / n).is_file()]
    conflicting_permissive: List[str] = []
    for mf in meta_files:
        mtxt = mf.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"\b(Apache-2\.0|Apache Software License|MIT|BSD-3-Clause|ISC)\b", mtxt, re.IGNORECASE):
            conflicting_permissive.append(mf.name)

    license_mismatch = lic_declares_dual_or_commercial and len(conflicting_permissive) > 0
    if license_mismatch:
        score -= 35.0
        findings.append({
            "rule_id": "KPF-PROV-LICENSE-MISMATCH",
            "severity": "error",
            "file": ", ".join(conflicting_permissive),
            "detail": "dual_license_vs_permissive_osi",
            "message": "LICENSE file declares commercial/dual-license restrictions while package metadata declares a permissive OSI license (risk of unintended permissive reuse).",
        })

    dep_files = [root / n for n in ("pyproject.toml", "requirements.txt", "package.json") if (root / n).is_file()]
    for df in dep_files:
        dtxt = df.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r"http://(?!localhost\b|127\.0\.0\.1\b|example\.com\b)[^\s\"'>]+", dtxt, re.IGNORECASE):
            score -= 15.0
            findings.append({
                "rule_id": "KPF-PROV-INSECURE-DEP-URL",
                "severity": "warning",
                "file": df.name,
                "detail": m.group(0)[:80],
                "message": "Unencrypted http:// dependency or metadata URL detected; prefer HTTPS.",
            })
            break

    has_notice_file = (root / "NOTICE").is_file() or (root / "NOTICE.md").is_file()
    # Anti-stripping guard: detect KPF-432/QGate PQ clones that drop OMNISAVALON/Ihor Dietochevskyi attribution
    claims_kpf_lineage = bool(re.search(r"\b(kpf-?432|qgate[- ]?pq)\b", combined_meta, re.IGNORECASE))
    if claims_kpf_lineage and not re.search(r"\b(omnisavalon|dietochevskyi)\b", combined_meta, re.IGNORECASE):
        score -= 25.0
        findings.append({
            "rule_id": "KPF-PROV-ATTR-STRIP",
            "severity": "error",
            "file": str(root.name),
            "detail": "missing_omnisavalon_lineage_attribution",
            "message": "Project claims KPF-432/QGate PQ lineage without preserving OMNISAVALON / Ihor Dietochevskyi attribution.",
        })
    has_licensing_continuum = (root / "LICENSING_CONTINUUM.md").is_file()
    if license_mismatch:
        license_model = "MISMATCHED_CONFLICT"
    elif has_license_file and has_licensing_continuum and (has_notice_file or has_citation_or_anchor):
        license_model = "EVOLUTIONARY_LICENSE_CONTINUUM"
    elif lic_declares_dual_or_commercial:
        license_model = "ALIGNED_DUAL_OR_PROPRIETARY"
    elif has_license_file:
        license_model = "ALIGNED_OPEN_SOURCE"
    else:
        license_model = "UNLICENSED"

    score = round(max(0.0, min(100.0, score)), 1)
    return {
        "score": score,
        "findings_count": len(findings),
        "error_count": sum(1 for f in findings if f.get("severity") == "error"),
        "warning_count": sum(1 for f in findings if f.get("severity") == "warning"),
        "has_license_file": has_license_file,
        "has_notice_file": has_notice_file,
        "has_licensing_continuum": has_licensing_continuum,
        "has_citation_or_anchor": has_citation_or_anchor,
        "license_mismatch_detected": license_mismatch,
        "license_model": license_model,
        "findings": findings,
    }


def evaluate_claim_and_news_hygiene(text: str, source_label: str = "inline") -> Dict[str, Any]:
    """Deterministically score security/cryptography articles or claims for Signal vs Unverified Hype."""
    raw = str(text or "")
    score = 50.0
    anchors: List[str] = []
    hype_flags: List[Dict[str, str]] = []

    has_standard = bool(re.search(
        r"\b(NIST|FIPS\s*(?:202|203|204|205)|CNSA\s*2\.0|RFC\s*\d+|CVE-\d{4}-\d+|ISO/IEC|CycloneDX|SARIF)\b",
        raw,
        re.IGNORECASE,
    ))
    if has_standard:
        score += 15.0
        anchors.append("STANDARD_OR_SPEC_REFERENCE")

    has_primitive = bool(re.search(
        r"\b(ML-?KEM|ML-?DSA|SLH-?DSA|X25519MLKEM768|RSA-?(?:1024|2048|4096)|ECDSA|Ed25519|TLSv1\.[23]|PresharedKey|OpenSSL\s*3\.5|SHAKE256|Module-?LWE|WOTS\+?)\b",
        raw,
        re.IGNORECASE,
    ))
    if has_primitive:
        score += 15.0
        anchors.append("CONCRETE_CRYPTO_OR_PROTOCOL_PRIMITIVE")

    has_repro = bool(re.search(
        r"(```|--(?:audit|probe|policy|report-html|cbom|sarif|mcp)\b|\b(?:pip install|git clone)\b|https?://(?:[^\s/]*\.)?(?:nist\.gov|ietf\.org|github\.com|cve\.org|openssl\.org)\b)",
        raw,
        re.IGNORECASE,
    ))
    if has_repro:
        score += 10.0
        anchors.append("REPRODUCIBLE_ARTIFACT_OR_PRIMARY_LINK")

    has_scope = bool(re.search(
        r"\b(limitation|caveat|not wire-compatible|reference implementation|no immediate threat|does not affect|without breaking|passive|under development|no release date)\b",
        raw,
        re.IGNORECASE,
    ))
    if has_scope:
        score += 10.0
        anchors.append("EXPLICIT_SCOPE_OR_CAVEAT")

    has_boundary_check = bool(re.search(
        r"\b(arXiv:\s*\d{4}\.\d+|Zenodo|limiting\s+case|boundary\s+condition|independent\s+audit|ablation|rebuttal|peer\s+review)\b",
        raw,
        re.IGNORECASE,
    ))
    if has_boundary_check:
        score += 8.0
        anchors.append("BOUNDARY_OR_LIMITING_CASE_ANCHOR")

    has_unbounded_ai_claim = bool(re.search(
        r"\b(?:AI\s+discovered|autonomous\s+proof\s+solved|millions\s+of\s+tokens\s+proved)\b",
        raw,
        re.IGNORECASE,
    )) and not has_boundary_check and not has_scope
    if has_unbounded_ai_claim:
        score -= 20.0
        hype_flags.append({
            "rule_id": "KPF-CLAIM-UNBOUNDED-AI-DERIVATION",
            "message": "AI derivation/proof claim lacks limiting-case verification, independent audit, or explicit boundary conditions.",
        })

    if re.search(
        r"\b(100%\s*unhackable|unbreakable\s+forever|impossible\s+to\s+hack|breaks\s+all\s+encryption\s+overnight|end\s+of\s+the\s+internet|quantum\s+apocalypse|military[-\s]grade\s+encryption)\b",
        raw,
        re.IGNORECASE,
    ):
        score -= 25.0
        hype_flags.append({
            "rule_id": "KPF-CLAIM-ABSOLUTE-HYPE",
            "message": "Absolute unsubstantiated cryptographic superlative or catastrophic hype detected.",
        })

    if re.search(r"\b(experts?\s+(?:say|warn|claim)|insiders?\s+reveal|secretly\s+broken|shocking\s+leak)\b", raw, re.IGNORECASE) and not has_standard:
        score -= 15.0
        hype_flags.append({
            "rule_id": "KPF-CLAIM-UNATTRIBUTED-AUTHORITY",
            "message": "Anonymous or vague authority cited without a verifiable CVE, RFC, or NIST specification.",
        })

    if len(raw.strip()) > 120 and not has_standard and not has_primitive:
        score -= 15.0
        hype_flags.append({
            "rule_id": "KPF-CLAIM-NO-TECHNICAL-ANCHORS",
            "message": "Security/tech claim lacks concrete algorithm parameters, protocol versions, or standards citations.",
        })

    score = round(max(0.0, min(100.0, score)), 1)
    if score >= 75.0 and len(hype_flags) == 0:
        verdict = "VERIFIABLE_ENGINEERING_SIGNAL"
    elif score >= 45.0:
        verdict = "PARTIAL_NEEDS_PRIMARY_SOURCE"
    else:
        verdict = "SENSATIONAL_OR_UNVERIFIED_HYPE"

    return {
        "source": source_label,
        "claim_hygiene_score": score,
        "verdict": verdict,
        "evidence_anchors": anchors,
        "hype_or_fud_flags": hype_flags,
        "verification_checklist": [
            "Check primary RFC / NIST FIPS / CVE / advisories directly instead of secondary headlines.",
            "Verify exact affected versions, protocol handshakes, and reproducible commands (--probe / --audit).",
            "Distinguish research capability announcements from immediate production exploitability.",
        ],
    }


def audit_web3_pqc_surface(root_dir: Union[str, Path]) -> Dict[str, Any]:
    """
    Audit Web3 / blockchain nodes, Move/Solidity/Rust/Go/TS codebases for classical signer
    and pairing-curve quantum exposure vs Sui/Zcash dual-orthogonal PQC readiness.
    """
    root = Path(root_dir).resolve()
    web3_suffixes = {".rs", ".move", ".sol", ".go", ".ts", ".js", ".py", ".toml", ".yaml", ".yml", ".json"}
    signer_re = re.compile(r"\b(secp256k1|k256|ecrecover|ed25519-dalek|Ed25519|schnorrkel)\b", re.IGNORECASE)
    pairing_re = re.compile(r"\b(BN254|alt_bn128|BLS12[-_]?381|Jubjub|Groth16|Sapling)\b", re.IGNORECASE)
    pqc_re = re.compile(
        r"\b(ML[-_]?DSA(?:[-_][A-Za-z0-9_]+|[-_]?\d+)?|SLH[-_]?DSA(?:[-_][A-Za-z0-9_]+)?|SPHINCS\+?|"
        r"X25519[-_]?MLKEM(?:768|1024)|SecP\d+r1MLKEM(?:768|1024)|Plonky3|Winterfell|WHIR)\b"
        r"|\bBonsai\b(?=.*(?:PQC|quantum|signature|Zcash|SPHINCS|hash))",
        re.IGNORECASE,
    )

    scanned = 0
    findings: List[Dict[str, Any]] = []
    classical_hits = 0
    pairing_hits = 0
    lattice_pqc_hits = 0
    hash_pqc_hits = 0
    transport_pqc_hits = 0

    for cur_root, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORE_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            if scanned >= 800:
                break
            fp = Path(cur_root) / fname
            if fp.suffix.lower() not in web3_suffixes:
                continue
            try:
                if fp.stat().st_size > 512_000:
                    continue
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            scanned += 1
            rel = str(fp.relative_to(root)).replace("\\", "/")

            # Strip self-matching auditor definitions if scanning auditor itself
            low_f = fp.name.lower()
            if low_f == "kpf432_shield.py" or "baseline" in low_f or low_f.endswith((".sarif", ".cbom.json")):
                continue

            for line_no, ln in enumerate(text.splitlines(), start=1):
                st = ln.strip()
                if not st or st.startswith(("#", "//")):
                    continue
                for m_sig in signer_re.finditer(st):
                    classical_hits += 1
                    findings.append({
                        "file": rel, "line": line_no, "layer": "web3",
                        "rule_id": "KPF-WEB3-CLASSICAL-SIGNER-EXPOSED", "severity": "warning",
                        "algorithm": m_sig.group(1),
                        "message": f"Classical Web3 signer primitive ({m_sig.group(1)}) requires hybrid ML-DSA/SLH-DSA migration path ({rel}:{line_no})",
                    })
                for m_pair in pairing_re.finditer(st):
                    pairing_hits += 1
                    findings.append({
                        "file": rel, "line": line_no, "layer": "web3",
                        "rule_id": "KPF-WEB3-PAIRING-ZK-EXPOSED", "severity": "error",
                        "algorithm": m_pair.group(1),
                        "message": f"Pairing/elliptic ZK curve ({m_pair.group(1)}) is vulnerable to Shor-class quantum discrete-log attacks; plan hash/STARK transition ({rel}:{line_no})",
                    })
                for m_pqc in pqc_re.finditer(st):
                    tok = m_pqc.group(0)
                    up = tok.upper()
                    if "ML-DSA" in up or "ML_DSA" in up or "MLDSA" in up:
                        lattice_pqc_hits += 1
                    elif "MLKEM" in up:
                        transport_pqc_hits += 1
                    else:
                        hash_pqc_hits += 1
                    findings.append({
                        "file": rel, "line": line_no, "layer": "web3",
                        "rule_id": "KPF-WEB3-PQC-HYBRID-READY", "severity": "note",
                        "algorithm": tok,
                        "message": f"Web3 post-quantum readiness primitive ({tok}) detected ({rel}:{line_no})",
                    })

    if classical_hits == 0 and pairing_hits == 0 and lattice_pqc_hits == 0 and hash_pqc_hits == 0 and transport_pqc_hits == 0:
        posture = "NO_WEB3_SURFACE"
        score = 100.0
    elif (lattice_pqc_hits > 0 and hash_pqc_hits > 0) and classical_hits == 0 and pairing_hits == 0:
        posture = "WEB3_PQC_HYBRID_READY"
        score = 100.0
    elif (lattice_pqc_hits > 0 or hash_pqc_hits > 0) and (classical_hits > 0 or pairing_hits > 0):
        posture = "WEB3_HYBRID_TRANSITION_PARTIAL"
        score = 72.0 if hash_pqc_hits > 0 else 58.0
    elif lattice_pqc_hits > 0 and hash_pqc_hits == 0:
        posture = "WEB3_LATTICE_ONLY_NO_HASH_BACKUP"
        score = 62.0
    else:
        posture = "WEB3_CLASSICAL_AND_PAIRING_EXPOSED"
        score = 22.0 if pairing_hits > 0 else 32.0

    return {
        "auditor": f"KPF-432 Web3 PQC Audit (v{VERSION})",
        "target": str(root),
        "files_scanned": scanned,
        "web3_posture": posture,
        "web3_readiness_score": score,
        "summary_counts": {
            "classical_signers": classical_hits,
            "pairing_zk_curves": pairing_hits,
            "lattice_pqc_signatures": lattice_pqc_hits,
            "hash_pqc_or_stark": hash_pqc_hits,
            "hybrid_p2p_kem": transport_pqc_hits,
        },
        "sui_zcash_benchmark_alignment": {
            "lattice_primary_ml_dsa_65": lattice_pqc_hits > 0,
            "hash_backup_slh_dsa_or_bonsai": hash_pqc_hits > 0,
            "hybrid_node_transport_mlkem": transport_pqc_hits > 0,
            "pairing_zk_retired": pairing_hits == 0,
        },
        "findings": findings[:150],
    }


def compare_probe_snapshots(
    prev_probes: Sequence[Dict[str, Any]],
    curr_probes: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    CUORE-style low-noise longitudinal probe drift analyzer: compares two --probe JSON
    snapshots (T0 vs T1) to catch silent TLS downgrades, expiry drops, or P-256 regressions.
    """
    def _key(item: Dict[str, Any]) -> str:
        if item.get("target"):
            return str(item["target"]).strip().lower()
        return f"{item.get('host', '')}:{item.get('port', 443)}".strip().lower()

    prev_map = {_key(p): p for p in (prev_probes or []) if isinstance(p, dict)}
    curr_map = {_key(p): p for p in (curr_probes or []) if isinstance(p, dict)}

    events: List[Dict[str, Any]] = []
    regressions = 0
    upgrades = 0

    for ep in sorted(set(prev_map.keys()) | set(curr_map.keys())):
        p0 = prev_map.get(ep)
        p1 = curr_map.get(ep)
        if p0 is None or p1 is None:
            continue

        tls0 = str(p0.get("tls_version") or "")
        tls1 = str(p1.get("tls_version") or "")
        if "1.3" in tls0 and tls1 and "1.3" not in tls1:
            regressions += 1
            events.append({
                "endpoint": ep, "rule_id": "KPF-DRIFT-TLS-DOWNGRADE", "severity": "error",
                "detail": f"{tls0} -> {tls1}",
                "message": f"Longitudinal TLS protocol downgrade on {ep}: {tls0} -> {tls1}.",
            })
        elif tls0 and "1.3" not in tls0 and "1.3" in tls1:
            upgrades += 1
            events.append({
                "endpoint": ep, "rule_id": "KPF-DRIFT-TLS-UPGRADE", "severity": "note",
                "detail": f"{tls0} -> {tls1}",
                "message": f"Positive TLS upgrade detected on {ep}: {tls0} -> {tls1}.",
            })

        p256_0 = bool(p0.get("chrome_mar2027_p256_exposed"))
        p256_1 = bool(p1.get("chrome_mar2027_p256_exposed"))
        if not p256_0 and p256_1:
            regressions += 1
            events.append({
                "endpoint": ep, "rule_id": "KPF-DRIFT-P256-REGRESSION", "severity": "error",
                "detail": "chrome_mar2027_p256_exposed: False -> True",
                "message": f"Chrome Mar 15 2027 ECDSA P-256 regression detected on {ep}.",
            })
        elif p256_0 and not p256_1:
            upgrades += 1
            events.append({
                "endpoint": ep, "rule_id": "KPF-DRIFT-PQC-UPGRADE", "severity": "note",
                "detail": "chrome_mar2027_p256_exposed: True -> False",
                "message": f"Chrome Mar 2027 P-256 exposure cleared on {ep}.",
            })

        d0 = p0.get("cert_days_remaining")
        d1 = p1.get("cert_days_remaining")
        if isinstance(d1, (int, float)) and d1 <= 14 and (not isinstance(d0, (int, float)) or d1 < d0 or d0 > 14):
            regressions += 1
            events.append({
                "endpoint": ep, "rule_id": "KPF-DRIFT-CERT-EXPIRY-CRITICAL", "severity": "error",
                "detail": f"cert_days_remaining: {d0} -> {d1}",
                "message": f"Certificate expiry entered <= 14d danger zone on {ep} ({d1}d left).",
            })

    if regressions > 0:
        snr_status = "SILENT_REGRESSION_DETECTED"
    elif upgrades > 0:
        snr_status = "POSITIVE_PQC_EVOLUTION"
    else:
        snr_status = "CRYSTAL_STABLE"

    return {
        "auditor": f"KPF-432 CUORE Longitudinal Drift (v{VERSION})",
        "compared_endpoints": len(set(prev_map.keys()) & set(curr_map.keys())),
        "regressions_count": regressions,
        "upgrades_count": upgrades,
        "drift_snr_status": snr_status,
        "events": events,
    }


# =============================================================================
# TIERED CRYPTO-AGILITY POLICY (observe | hybrid | enforce) & RATCHET BASELINE
# =============================================================================

def _collect_ratchet_items(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Collect actionable risk findings for baseline comparison (excludes positive PQC signals)."""
    items: List[Dict[str, Any]] = []
    posture = str(report.get("posture") or "")
    classical_risk = bool(report.get("classical_exposure_risk"))
    lattice_mono = bool(report.get("lattice_monoculture_risk"))
    scoring_basis = report.get("scoring_basis")

    for fnd in report.get("findings") or []:
        fam = fnd.get("family", "")
        if fnd.get("file_kind", "code") == "docs" and scoring_basis == "code_and_manifests":
            continue
        if (fam == "CLASSICAL_ASYMMETRIC" and (classical_risk or posture != "POLYPHONIC_MULTI_BASIS_READY")) or (
            fam == "STRUCTURED_LATTICE_PQC" and lattice_mono
        ):
            fp = fnd.get("fingerprint") or compute_finding_fingerprint(fnd)
            items.append({**fnd, "fingerprint": fp})

    for inf in (report.get("infrastructure") or {}).get("findings") or []:
        if inf.get("severity") in ("error", "warning"):
            fp = inf.get("fingerprint") or compute_finding_fingerprint(inf)
            items.append({**inf, "fingerprint": fp})

    for hyg in (report.get("hygiene") or {}).get("findings") or []:
        fp = hyg.get("fingerprint") or compute_finding_fingerprint(hyg)
        items.append({**hyg, "fingerprint": fp})

    return items


def build_baseline_snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    """Build a deterministic JSON baseline snapshot for progressive crypto-agility ratcheting."""
    items = _collect_ratchet_items(report)
    seen: set[str] = set()
    entries: List[Dict[str, Any]] = []
    for it in items:
        fp = str(it["fingerprint"])
        if fp in seen:
            continue
        seen.add(fp)
        entries.append({
            "fingerprint": fp,
            "file": str(it.get("file") or ""),
            "rule_id": str(it.get("rule_id") or ""),
            "algorithm": str(it.get("algorithm") or ""),
            "detail": str(it.get("detail") or ""),
        })
    entries.sort(key=lambda e: (e["file"], e["rule_id"], e["fingerprint"]))
    return {
        "schema": "kpf432-ratchet-baseline-v1",
        "version": VERSION,
        "target": str(report.get("target") or ""),
        "diversity_score": float(report.get("diversity_score") or 0.0),
        "posture": str(report.get("posture") or ""),
        "fingerprints": sorted(seen),
        "entries": entries,
    }


def evaluate_ratchet_baseline(report: Dict[str, Any], baseline: Dict[str, Any]) -> Dict[str, Any]:
    """Compare current actionable findings against a stored baseline and block regressions."""
    base_fps = set(str(x) for x in (baseline.get("fingerprints") or []))
    base_score = float(baseline.get("diversity_score") or 0.0)
    cur_score = float(report.get("diversity_score") or 0.0)
    items = _collect_ratchet_items(report)

    cur_fps = {str(it["fingerprint"]) for it in items}
    new_fps = sorted(cur_fps - base_fps)
    resolved_fps = sorted(base_fps - cur_fps)
    unchanged_fps = sorted(cur_fps & base_fps)

    new_fp_set = set(new_fps)
    new_findings = [it for it in items if str(it["fingerprint"]) in new_fp_set]
    score_delta = round(cur_score - base_score, 2)
    ratchet_passed = (len(new_findings) == 0) and (score_delta >= 0.0)

    return {
        "baseline_target": str(baseline.get("target") or ""),
        "baseline_score": base_score,
        "current_score": cur_score,
        "score_delta": score_delta,
        "new_findings_count": len(new_findings),
        "resolved_count": len(resolved_fps),
        "unchanged_count": len(unchanged_fps),
        "new_fingerprints": new_fps,
        "resolved_fingerprints": resolved_fps,
        "new_findings": new_findings[:100],
        "ratchet_passed": ratchet_passed,
    }


def evaluate_migration_policy(
    report: Dict[str, Any],
    mode: str = "observe",
    ratchet: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate Crypto-Agility maturity tier and enforce observe | hybrid | enforce | ai-accelerated-2027 policy."""
    norm_mode = str(mode or "observe").strip().lower().replace("_", "-")
    if norm_mode not in {"observe", "hybrid", "enforce", "ai-accelerated-2027"}:
        raise ValueError(f"Unsupported policy mode: {mode!r}")

    posture = str(report.get("posture") or "")
    classical_risk = bool(report.get("classical_exposure_risk"))
    lattice_mono = bool(report.get("lattice_monoculture_risk"))
    polyphonic = bool(report.get("polyphonic_hybrid_ready"))
    infra = report.get("infrastructure") or {}
    infra_critical = int(infra.get("critical_count") or 0)
    infra_warnings = int(infra.get("warning_count") or 0)
    hygiene_clean = bool((report.get("hygiene") or {}).get("clean", True))
    hybrid_kex = bool(infra.get("hybrid_pqc_kex_detected"))
    tls_probes = report.get("tls_probes") or []
    critical_probes = sum(1 for p in tls_probes if str(p.get("risk_level") or "").upper() == "CRITICAL")

    if polyphonic and not classical_risk and infra_critical == 0 and hygiene_clean:
        tier = "TIER_3_MULTI_BASIS_READY"
    elif lattice_mono:
        tier = "TIER_2_LATTICE_MONOCULTURE"
    elif posture in ("HYBRID_TRANSITION_PARTIAL", "SINGLE_NON_LATTICE_PQC") or hybrid_kex:
        tier = "TIER_1_HYBRID_TRANSITION"
    elif not classical_risk and infra_critical == 0 and infra_warnings == 0:
        tier = "TIER_1_OBSERVE_BASELINE"
    else:
        tier = "TIER_0_CLASSICAL_EXPOSED"

    ratchet_ok = bool(ratchet and ratchet.get("ratchet_passed"))
    blockers: List[str] = []
    if norm_mode == "observe":
        policy_passed = True
    elif norm_mode == "hybrid":
        if classical_risk:
            blockers.append("CLASSICAL_ONLY_NO_PQC_TRANSITION")
        if infra_critical > 0:
            blockers.append(f"INFRA_CRITICAL_PERIMETER({infra_critical})")
        policy_passed = (len(blockers) == 0) or ratchet_ok
    elif norm_mode == "ai-accelerated-2027":
        infra_rids = {str(x.get("rule_id") or "") for x in (infra.get("findings") or [])}
        probe_rids = {str(f.get("rule_id") or "") for p in tls_probes for f in (p.get("findings") or [])}
        p256_triggered = any("ECDSA-P256-MAR2027" in rid for rid in (infra_rids | probe_rids))
        if p256_triggered:
            blockers.append("ECDSA_P256_CHROME_MAR2027_EXPOSURE")
        if classical_risk:
            blockers.append("CLASSICAL_EXPOSURE_BEFORE_2027_H1")
        if infra_critical > 0:
            blockers.append(f"INFRA_CRITICAL_PERIMETER({infra_critical})")
        if critical_probes > 0:
            blockers.append(f"LIVE_TLS_PROBE_CRITICAL({critical_probes})")
        if not hygiene_clean:
            blockers.append("UNICODE_HYGIENE_VIOLATION")
        policy_passed = len(blockers) == 0
    else:  # enforce
        if classical_risk:
            blockers.append("CLASSICAL_EXPOSURE_PRESENT")
        if lattice_mono:
            blockers.append("LATTICE_MONOCULTURE_NO_ORTHOGONAL_BACKUP")
        if infra_critical > 0:
            blockers.append(f"INFRA_CRITICAL_PERIMETER({infra_critical})")
        if not hygiene_clean:
            blockers.append("UNICODE_HYGIENE_VIOLATION")
        if not polyphonic:
            blockers.append("MULTI_BASIS_PQC_NOT_ACHIEVED")
        policy_passed = len(blockers) == 0

    rule_ids = {str(x.get("rule_id") or "") for x in (infra.get("findings") or [])}
    steps: List[str] = []
    if "KPF-INFRA-PRIVATE-KEY-EXPOSED" in rule_ids:
        steps.append("Remove committed PEM private key files from repository and rotate compromised keys immediately.")
    if rule_ids & {"KPF-INFRA-TLS-LEGACY-PROTOCOL", "KPF-INFRA-TLS12-ONLY", "KPF-INFRA-TLS-CLASSICAL-GROUPS"}:
        steps.append("Upgrade TLS configs to TLSv1.3 and enable hybrid PQC KEM groups (e.g. X25519MLKEM768).")
    if rule_ids & {"KPF-INFRA-SSH-LEGACY-RSA", "KPF-INFRA-SSH-CLASSICAL-KEX", "KPF-INFRA-SSH-WEAK-KEX", "KPF-INFRA-SSH-RSA-KEY", "KPF-INFRA-SSH-WEAK-KEY"}:
        steps.append("Replace ssh-rsa/ssh-dss SSH keys with Ed25519 + enable KexAlgorithms mlkem768x25519-sha256.")
    if rule_ids & {"KPF-INFRA-X509-RSA", "KPF-INFRA-X509-RSA-WEAK", "KPF-INFRA-X509-SHA1", "KPF-INFRA-X509-CLASSICAL-ECC", "KPF-INFRA-X509-ECDSA-P256-MAR2027", "KPF-INFRA-CONFIG-ECDSA-P256-MAR2027", "KPF-INFRA-K8S-CERTMANAGER-CLASSICAL"}:
        steps.append("Migrate X.509 / cert-manager certificates off ECDSA P-256 (Chrome March 15, 2027 CA distrust / Mozilla phase-out), SHA-1, and RSA-<2048 toward P-384/RSA-3072+ chains + X25519MLKEM768 and stage PQC certificates.")
    if lattice_mono:
        if norm_mode == "ai-accelerated-2027":
            steps.append("Accelerate orthogonal hash-based (SLH-DSA/XMSS/WOTS+) or code-based fallback to eliminate lattice monoculture alongside H1 2027 classical retirement.")
        else:
            steps.append("Break structured-lattice monoculture by adding an orthogonal hash-based (SLH-DSA/WOTS+) or code-based fallback.")
    if classical_risk and not steps:
        steps.append("Inventory classical RSA/ECDSA dependencies with --write-baseline and adopt --mode hybrid transition.")
    if not steps:
        steps.append("Perimeter and multi-basis posture are clean; keep --mode enforce active in CI.")

    return {
        "policy_mode": norm_mode,
        "current_tier": tier,
        "policy_passed": policy_passed,
        "deadline_target": "2027-H1" if norm_mode == "ai-accelerated-2027" else None,
        "ratchet_waiver_applied": bool(norm_mode == "hybrid" and blockers and ratchet_ok),
        "blockers": blockers,
        "recommended_steps": steps,
    }


def evaluate_holistic_resilience_radar(
    report: Dict[str, Any],
    ratchet: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute 8-axis Holistic Resilience Radar, weak-link Harmonic Index, and rebalance directives."""
    infra = report.get("infrastructure") or {}
    hygiene = report.get("hygiene") or {}
    mig = report.get("migration") or {}
    probes = report.get("tls_probes") or []
    infra_findings = infra.get("findings") or []
    rule_ids = {str(x.get("rule_id") or "") for x in infra_findings}
    probe_rule_ids = {
        str(f.get("rule_id") or "")
        for p in probes
        for f in (p.get("findings") or [])
    }

    classical_risk = bool(report.get("classical_exposure_risk"))
    lattice_mono = bool(report.get("lattice_monoculture_risk"))
    polyphonic = bool(report.get("polyphonic_hybrid_ready"))

    # 1. Mathematical Foundation
    math_score = float(report.get("diversity_score") or 0.0)
    if polyphonic and not classical_risk:
        math_score = 100.0
    else:
        if lattice_mono:
            math_score = min(math_score, 55.0)
        if classical_risk:
            math_score = min(math_score, 30.0)
    math_score = round(max(0.0, min(100.0, math_score)), 1)

    # 2. Live Perimeter
    infra_files_scanned = int(infra.get("infra_files_scanned") or 0)
    infra_crit = int(infra.get("critical_count") or 0)
    infra_warn = int(infra.get("warning_count") or 0)
    crit_probes = sum(1 for p in probes if str(p.get("risk_level") or "").upper() == "CRITICAL")
    mod_probes = sum(1 for p in probes if str(p.get("risk_level") or "").upper() == "MODERATE")
    perim_score = 75.0 if (infra_files_scanned > 0 or len(probes) > 0) else 60.0
    if infra.get("hybrid_pqc_kex_detected") or any(p.get("hybrid_pqc_kex_negotiated") for p in probes):
        perim_score += 15.0
    if infra.get("pqc_certificates_detected") or any(p.get("cert_pqc_ready") for p in probes):
        perim_score += 10.0
    perim_score -= 25.0 * infra_crit
    perim_score -= 10.0 * infra_warn
    perim_score -= 20.0 * crit_probes
    perim_score -= 8.0 * mod_probes
    perim_score = round(max(0.0, min(100.0, perim_score)), 1)

    # 3. Inventory Visibility
    files_scanned = int(report.get("files_scanned") or 0)
    inv_score = 40.0
    if files_scanned > 0 or len(probes) > 0:
        inv_score += 25.0
    if infra_files_scanned > 0 or len(probes) > 0:
        inv_score += 20.0
    if bool(report.get("families")) or bool(report.get("scoring_basis")):
        inv_score += 10.0
    if ratchet is not None:
        inv_score += 5.0
    inv_score = round(max(0.0, min(100.0, inv_score)), 1)

    # 4. Crypto Agility
    policy_mode = str(mig.get("policy_mode") or "observe").strip().lower().replace("_", "-")
    agility_score = 35.0
    if ratchet is not None:
        agility_score += 20.0 if ratchet.get("ratchet_passed") else 10.0
    if policy_mode in {"hybrid", "enforce", "ai-accelerated-2027"}:
        agility_score += 15.0
    if not classical_risk:
        agility_score += 15.0
    if polyphonic or infra.get("hybrid_pqc_kex_detected"):
        agility_score += 15.0
    if lattice_mono:
        agility_score -= 15.0
    agility_score = round(max(0.0, min(100.0, agility_score)), 1)

    # 5. Code & Prompt Hygiene (including Formal Proof Axiom/Kernel Hygiene)
    hyg_clean = bool(hygiene.get("clean", True))
    hyg_err = int(hygiene.get("error_count") or 0)
    hyg_warn = int(hygiene.get("warning_count") or 0)
    proof_hyg = report.get("formal_proof_hygiene") or {}
    proof_holes = int(proof_hyg.get("holes_count") or 0)
    proof_bypasses = int(proof_hyg.get("kernel_bypasses_count") or 0)
    proof_axioms = int(proof_hyg.get("custom_axioms_count") or 0)
    if hyg_clean and proof_holes == 0 and proof_bypasses == 0 and proof_axioms == 0:
        hygiene_score = 100.0
    else:
        raw_hyg = 100.0 - 35.0 * hyg_err - 15.0 * hyg_warn - 30.0 * proof_holes - 30.0 * proof_bypasses - 10.0 * proof_axioms
        hygiene_score = round(max(0.0, raw_hyg), 1)

    # 6. Defensive Sovereignty
    sov_score = 100.0
    if "KPF-INFRA-PRIVATE-KEY-EXPOSED" in rule_ids:
        sov_score -= 40.0
    if any(p.get("connected") and p.get("cert_verified") is False for p in probes):
        sov_score -= 15.0
    sov_score = round(max(0.0, min(100.0, sov_score)), 1)

    # 7. Provenance & License Integrity
    prov = report.get("provenance") or {}
    prov_rules = {str(x.get("rule_id") or "") for x in (prov.get("findings") or [])}
    prov_score = round(max(0.0, min(100.0, float(prov.get("score") if prov.get("score") is not None else 65.0))), 1)

    # 8. Information & Claim Hygiene
    claim_hyg = report.get("claim_hygiene") or {}
    claim_score = round(max(0.0, min(100.0, float(claim_hyg.get("claim_hygiene_score") if claim_hyg.get("claim_hygiene_score") is not None else 75.0))), 1)

    axes: Dict[str, float] = {
        "mathematical_foundation": math_score,
        "live_perimeter": perim_score,
        "inventory_visibility": inv_score,
        "crypto_agility": agility_score,
        "code_and_prompt_hygiene": hygiene_score,
        "defensive_sovereignty": sov_score,
        "provenance_and_license_integrity": prov_score,
        "information_and_claim_hygiene": claim_score,
    }
    axis_values = list(axes.values())
    n_axes = float(len(axis_values))
    arithmetic_mean = round(sum(axis_values) / n_axes, 2)
    harmonic_raw = n_axes / sum(1.0 / max(v, 5.0) for v in axis_values)
    imbalance_spread = round(max(axis_values) - min(axis_values), 2)
    skew_penalty = round(max(0.0, (imbalance_spread - 25.0) * 0.25), 2)
    harmonic_resilience_index = round(max(0.0, min(100.0, harmonic_raw - skew_penalty)), 2)

    sorted_axes = sorted(axes.items(), key=lambda kv: (kv[1], kv[0]))
    weak_candidates = [{"axis": k, "score": v} for k, v in sorted_axes if v < 75.0]
    if len(weak_candidates) < 2:
        weak_candidates = [{"axis": k, "score": v} for k, v in sorted_axes[:2]]

    if min(axis_values) < 35.0 or harmonic_resilience_index < 45.0:
        balance_verdict = "CRITICAL_FOUNDATION_EXPOSED"
    elif imbalance_spread >= 30.0 or min(axis_values) < 70.0:
        balance_verdict = "SKEWED_SPECIALIST_REBALANCE_NEEDED"
    else:
        balance_verdict = "HARMONIC_ALL_ROUND_READY"

    tier0: List[str] = []
    if "KPF-INFRA-PRIVATE-KEY-EXPOSED" in rule_ids:
        tier0.append("Committed private key PEM detected (KPF-INFRA-PRIVATE-KEY-EXPOSED); remove and rotate immediately.")
    if rule_ids & {"KPF-INFRA-TLS-LEGACY-PROTOCOL", "KPF-INFRA-X509-RSA-WEAK", "KPF-INFRA-X509-SHA1", "KPF-INFRA-SSH-LEGACY-RSA", "KPF-INFRA-SSH-WEAK-KEY"}:
        tier0.append("Weak or legacy TLS/SSH/X.509 primitives found in infrastructure configuration.")
    if not hyg_clean and hyg_err > 0:
        tier0.append("CVE-2021-42574 BiDi override or critical Unicode hygiene artifact detected.")
    if crit_probes > 0 or (probe_rule_ids & {"KPF-PROBE-TLS-LEGACY", "KPF-PROBE-CERT-SHA1", "KPF-PROBE-CERT-RSA-WEAK", "KPF-PROBE-CERT-EXPIRED", "KPF-PROBE-CERT-ECDSA-P256-MAR2027", "KPF-PROBE-CA-ECDSA-P256-MAR2027"}):
        tier0.append("Live TLS probe identified CRITICAL certificate or protocol exposure.")
    if any("ECDSA-P256-MAR2027" in rid for rid in (rule_ids | probe_rule_ids)):
        tier0.append("ECDSA P-256 (secp256r1) certificate/CA or config detected: exposed to Google Chrome March 15, 2027 CA distrust deadline and Mozilla P-256 phase-out.")
    if proof_holes > 0 or proof_bypasses > 0:
        tier0.append("Formal proof trust-kernel hole or bypass detected (sorry/Admitted/native_decide/implemented_by): compilation alone does not establish soundness.")

    tier1: List[str] = []
    if classical_risk:
        tier1.append("Retire standalone RSA/ECDSA/Ed25519 exposure before H1 2027 using hybrid PQC primitives.")
    if rule_ids & {"KPF-INFRA-TLS12-ONLY", "KPF-INFRA-TLS-CLASSICAL-GROUPS", "KPF-INFRA-SSH-CLASSICAL-KEX", "KPF-INFRA-OPENSSL-PRE-35", "KPF-INFRA-WIREGUARD-NO-PSK"}:
        tier1.append("Upgrade perimeter configs to TLSv1.3 + X25519MLKEM768, OpenSSL >= 3.5, SSH mlkem768x25519-sha256, and WireGuard PSK.")
    if infra_files_scanned == 0 and len(probes) == 0:
        tier1.append("No infrastructure configs or live TLS endpoints probed yet; add --probe host:443 for H1 2027 visibility.")
    if "KPF-PROV-LICENSE-MISMATCH" in prov_rules:
        tier1.append("Align LICENSE.md commercial/dual-license terms with pyproject.toml/CITATION.cff metadata to prevent unintended permissive reuse.")

    tier2: List[str] = []
    if lattice_mono:
        tier2.append("Add orthogonal non-lattice backup (SLH-DSA / XMSS / WOTS+ or code-based HQC/McEliece) to eliminate lattice monoculture.")
    if ratchet is None or policy_mode == "observe":
        tier2.append("Lock in a --write-baseline ratchet and promote CI gate to --policy hybrid or --policy ai-accelerated-2027.")
    if claim_score < 70.0:
        tier2.append("Strengthen documentation/claims with explicit NIST/RFC/CVE citations, reproducible commands, and clear scope caveats.")

    action_map = {
        "mathematical_foundation": "Retire standalone classical public-key usage and pair ML-KEM/ML-DSA with orthogonal hash-based (SLH-DSA/WOTS+) signatures.",
        "live_perimeter": "Harden TLS/SSH/WireGuard configs (TLSv1.3 + X25519MLKEM768, OpenSSL >= 3.5, WireGuard PSK) and verify with --probe host:443.",
        "inventory_visibility": "Export full CycloneDX 1.6 CBOM (--cbom) and SARIF 2.1.0 (--sarif) across source, manifests, infra configs, and live endpoints.",
        "crypto_agility": "Save an immutable snapshot via --write-baseline and enforce --baseline with --policy ai-accelerated-2027 in CI.",
        "code_and_prompt_hygiene": "Strip CVE-2021-42574 BiDi override controls, zero-width invisibles, and stray script tokens, and enforce --fail-on-hygiene.",
        "defensive_sovereignty": "Eliminate committed private keys from git history, validate live X.509 chains strictly, and preserve defensive-only controls.",
        "provenance_and_license_integrity": "Align LICENSE file with package manifest metadata (fix KPF-PROV-LICENSE-MISMATCH), maintain CITATION.cff and signed release checksums.",
        "information_and_claim_hygiene": "Anchor technical claims with primary NIST/RFC/CVE citations, reproducible commands, and honest scope caveats; avoid hype.",
    }
    directives: List[Dict[str, Any]] = []
    for axis_name, axis_val in sorted_axes:
        if axis_val < 100.0:
            prio = "P0" if axis_val < 70.0 else ("P1" if axis_val < 85.0 else "P2")
            directives.append({
                "axis": axis_name,
                "priority": prio,
                "current_score": axis_val,
                "target_score": 100.0,
                "agent_action": action_map[axis_name],
                "guardrail": "DEFENSIVE_HARDENING_ONLY",
            })
    if not directives:
        directives.append({
            "axis": sorted_axes[0][0],
            "priority": "P2",
            "current_score": sorted_axes[0][1],
            "target_score": 100.0,
            "agent_action": "All 8 holistic axes are at 100.0/100; keep --policy ai-accelerated-2027 and --baseline active in CI.",
            "guardrail": "DEFENSIVE_HARDENING_ONLY",
        })

    # Parallel Diffusion-AR holistic convergence roadmap across all axes < 100.0 simultaneously
    lagging_axes = [name for name, val in sorted_axes if val < 100.0]
    if not lagging_axes:
        parallel_diffusion_roadmap = {
            "mode": "HARMONIC_EQUILIBRIUM",
            "waves_needed": 0,
            "sequential_steps_replaced": 0,
            "parallel_speedup_factor": 1.0,
            "initial_harmonic_index": harmonic_resilience_index,
            "projected_harmonic_index": 100.0,
            "waves": [],
        }
    else:
        inv_phi = 0.6180339887498949
        phi_val = 1.618033988749895
        wave_alphas = (inv_phi, 0.85, 1.0)
        sim_axes = dict(axes)
        wave_entries: List[Dict[str, Any]] = []
        for wave_idx, alpha in enumerate(wave_alphas, start=1):
            updated_now: List[str] = []
            for axis_name in lagging_axes:
                cur_val = sim_axes[axis_name]
                if cur_val < 100.0:
                    updated_now.append(axis_name)
                    if alpha >= 1.0:
                        sim_axes[axis_name] = 100.0
                    else:
                        gap = 100.0 - cur_val
                        boost = gap * alpha * (1.0 + 0.08 * (gap / 100.0) * phi_val)
                        sim_axes[axis_name] = round(min(99.5, cur_val + boost), 1)
            sim_vals = list(sim_axes.values())
            sim_h_raw = float(len(sim_vals)) / sum(1.0 / max(v, 5.0) for v in sim_vals)
            sim_spread = round(max(sim_vals) - min(sim_vals), 2)
            sim_penalty = round(max(0.0, (sim_spread - 25.0) * 0.25), 2)
            sim_h = round(max(0.0, min(100.0, sim_h_raw - sim_penalty)), 2)
            wave_entries.append({
                "wave": wave_idx,
                "phase": "AR_BOUNDARY_VERIFICATION_LOCK" if wave_idx == 3 else ("JOINT_COHERENCE_CONTRACT" if wave_idx == 2 else "PARALLEL_MASK_BURST_PHI"),
                "axes_updated": updated_now,
                "projected_harmonic_index": sim_h,
                "projected_spread": sim_spread,
            })
        parallel_diffusion_roadmap = {
            "mode": "HYBRID_PARALLEL_CONVERGENCE",
            "waves_needed": 3,
            "sequential_steps_replaced": len(lagging_axes),
            "parallel_speedup_factor": round(max(1.0, len(lagging_axes) / 3.0), 2),
            "initial_harmonic_index": harmonic_resilience_index,
            "projected_harmonic_index": 100.0,
            "waves": wave_entries,
        }

    return {
        "axes": axes,
        "arithmetic_mean": arithmetic_mean,
        "harmonic_resilience_index": harmonic_resilience_index,
        "imbalance_spread": imbalance_spread,
        "skew_penalty": skew_penalty,
        "balance_verdict": balance_verdict,
        "weakest_axes": weak_candidates,
        "h1_2027_urgency_buckets": {
            "TIER_0_IMMEDIATE_CRITICAL": tier0,
            "TIER_1_PRE_2027_H1": tier1,
            "TIER_2_MULTI_BASIS_ORTHOGONAL": tier2,
        },
        "rebalance_directives": directives,
        "parallel_diffusion_roadmap": parallel_diffusion_roadmap,
        "defensive_guardrail": "DEFENSIVE_HARDENING_ONLY",
    }


def format_sarif_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Export CIRG posture, infra perimeter & Unicode BiDi hygiene findings as SARIF 2.1.0."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    posture = str(report.get("posture") or "")
    classical_risk = bool(report.get("classical_exposure_risk"))
    lattice_mono = bool(report.get("lattice_monoculture_risk"))
    ratchet = report.get("ratchet")
    new_fp_set = set((ratchet or {}).get("new_fingerprints") or []) if isinstance(ratchet, dict) else set()
    has_ratchet = isinstance(ratchet, dict)

    def ensure_rule(rule_id: str, short_desc: str, level: str) -> None:
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": level},
            }

    def add_result(
        rule_id: str,
        level: str,
        text: str,
        uri: str,
        start_line: int,
        start_col: Optional[int] = None,
        fp: str = "",
    ) -> None:
        region: Dict[str, Any] = {"startLine": max(1, int(start_line))}
        if start_col is not None and int(start_col) >= 1:
            region["startColumn"] = int(start_col)
        entry: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": text},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(uri)},
                    "region": region,
                }
            }],
        }
        if has_ratchet and fp:
            entry["baselineState"] = "new" if fp in new_fp_set else "unchanged"
        results.append(entry)

    for fnd in report.get("findings") or []:
        fam = fnd.get("family", "")
        fkind = fnd.get("file_kind", "code")
        if fkind == "docs" and report.get("scoring_basis") == "code_and_manifests":
            continue
        fp = str(fnd.get("fingerprint") or compute_finding_fingerprint(fnd))
        if fam == "CLASSICAL_ASYMMETRIC" and (classical_risk or posture != "POLYPHONIC_MULTI_BASIS_READY"):
            rid = str(fnd["rule_id"])
            lvl = "error" if classical_risk else "warning"
            ensure_rule(rid, "Classical asymmetric cryptography exposed to quantum Shor-style breaks", lvl)
            add_result(rid, lvl, f"Detected {fnd['algorithm']} in {fkind} ({fnd['file']}:{fnd['line']})", fnd["file"], fnd["line"], fp=fp)
        elif fam == "STRUCTURED_LATTICE_PQC" and lattice_mono:
            rid = "KPF-CIRG-LATTICE-MONOCULTURE"
            ensure_rule(rid, "Structured-lattice PQC used without an orthogonal non-lattice backup", "warning")
            add_result(rid, "warning", f"Lattice monoculture risk: {fnd['algorithm']} without hash-based/code-based diversity ({fnd['file']}:{fnd['line']})", fnd["file"], fnd["line"], fp=fp)

    for inf in (report.get("infrastructure") or {}).get("findings") or []:
        sev = str(inf.get("severity") or "warning")
        if sev not in ("error", "warning"):
            continue
        rid = str(inf["rule_id"])
        fp = str(inf.get("fingerprint") or compute_finding_fingerprint(inf))
        ensure_rule(rid, f"Infrastructure perimeter quantum readiness issue ({inf.get('category', 'INFRA')})", sev)
        add_result(rid, sev, str(inf.get("message") or rid), inf["file"], inf.get("line", 1), fp=fp)

    for probe in report.get("tls_probes") or []:
        uri = f"tls://{probe.get('host', 'unknown')}:{probe.get('port', 443)}"
        for pf in probe.get("findings") or []:
            sev = str(pf.get("severity") or "warning")
            if sev not in ("error", "warning"):
                continue
            rid = str(pf["rule_id"])
            ensure_rule(rid, f"Live TLS endpoint cryptographic posture ({pf.get('category', 'TLS_PROBE')})", sev)
            add_result(rid, sev, str(pf.get("message") or rid), uri, 1)

    for hyg in (report.get("hygiene") or {}).get("findings") or []:
        rid = str(hyg["rule_id"])
        lvl = "error" if hyg.get("severity") == "error" else "warning"
        fp = str(hyg.get("fingerprint") or compute_finding_fingerprint(hyg))
        ensure_rule(rid, "Unicode BiDi override (CVE-2021-42574), zero-width char, or stray script token", lvl)
        add_result(rid, lvl, str(hyg.get("message") or rid), hyg["file"], hyg.get("line", 1), hyg.get("col"), fp=fp)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "KPF-432 CIRG Diversity & Hygiene Auditor",
                    "version": VERSION,
                    "informationUri": "https://github.com/OMNISAVALON/kpf432-pqc-shield",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def format_cyclonedx_cbom(report: Dict[str, Any]) -> Dict[str, Any]:
    """Export detected cryptographic code & infra assets as a CycloneDX 1.6 CBOM JSON document."""
    seed_hex = shake256_hex(json.dumps({"target": report.get("target"), "families": report.get("families")}, sort_keys=True), 16)
    serial_uuid = f"{seed_hex[0:8]}-{seed_hex[8:12]}-4{seed_hex[13:16]}-8{seed_hex[17:20]}-{seed_hex[20:32]}"
    components: List[Dict[str, Any]] = []
    families = report.get("families") or {}
    for fam, info in families.items():
        algos = info.get("algorithms") or {}
        files_map = info.get("files") or {}
        for algo, file_cnt in sorted(algos.items()):
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"crypto:{fam}:{algo}",
                "name": algo,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": _CYCLONEDX_PRIMITIVE_MAP.get(algo, "other"),
                    },
                },
                "properties": [
                    {"name": "kpf432:family", "value": fam},
                    {"name": "kpf432:fileCount", "value": str(file_cnt)},
                    {"name": "kpf432:sampleFiles", "value": ", ".join(files_map.get(algo, [])[:5])},
                ],
            })

    seen_infra_refs: set[str] = set()
    for inf in (report.get("infrastructure") or {}).get("findings") or []:
        rid = str(inf.get("rule_id") or "")
        detail = str(inf.get("detail") or inf.get("algorithm") or "")
        f_path = str(inf.get("file") or "")
        b_ref = f"infra:{rid}:{detail}:{f_path}"
        if b_ref in seen_infra_refs:
            continue
        seen_infra_refs.add(b_ref)
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": b_ref,
            "name": f"{detail} ({f_path})" if detail else f_path,
            "cryptoProperties": {
                "assetType": str(inf.get("asset_type") or "related-crypto-material"),
            },
            "properties": [
                {"name": "kpf432:layer", "value": "infra"},
                {"name": "kpf432:ruleId", "value": rid},
                {"name": "kpf432:detail", "value": detail},
                {"name": "kpf432:severity", "value": str(inf.get("severity") or "")},
            ],
        })

    for probe in report.get("tls_probes") or []:
        target_label = f"{probe.get('host', 'unknown')}:{probe.get('port', 443)}"
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"tls-probe:{target_label}",
            "name": f"TLS Endpoint {target_label} ({probe.get('tls_version') or 'unknown'})",
            "cryptoProperties": {
                "assetType": "protocol",
            },
            "properties": [
                {"name": "kpf432:layer", "value": "tls_probe"},
                {"name": "kpf432:tlsVersion", "value": str(probe.get("tls_version") or "")},
                {"name": "kpf432:cipher", "value": str(probe.get("cipher_name") or "")},
                {"name": "kpf432:certDetail", "value": str(probe.get("cert_detail") or "")},
                {"name": "kpf432:edgeProvider", "value": str(probe.get("edge_provider") or "")},
                {"name": "kpf432:riskLevel", "value": str(probe.get("risk_level") or "")},
            ],
        })

    migration = report.get("migration") or {}
    comp_props = [
        {"name": "kpf432:diversityScore", "value": str(report.get("diversity_score", 0.0))},
        {"name": "kpf432:posture", "value": str(report.get("posture", ""))},
        {"name": "kpf432:scoringBasis", "value": str(report.get("scoring_basis", ""))},
    ]
    if migration:
        comp_props.append({"name": "kpf432:migrationTier", "value": str(migration.get("current_tier", ""))})
        comp_props.append({"name": "kpf432:policyMode", "value": str(migration.get("policy_mode", ""))})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "kpf432-pqc-shield",
                    "version": VERSION,
                }]
            },
            "component": {
                "type": "application",
                "name": str(report.get("target") or "repository"),
                "properties": comp_props,
            },
        },
        "components": components,
    }


def validate_license_key(license_key: str) -> Dict[str, Any]:
    """Offline structural license tier recognition for Polar.sh / Creem.io commercial keys (0 tracking)."""
    clean = str(license_key or "").strip()
    if not clean:
        return {
            "tier": "OPEN_SOURCE_CORE",
            "commercial_authorized": False,
            "provider_hint": "none",
            "key_digest_prefix": "",
        }
    upper = clean.upper()
    valid_fmt = bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9\-_]{11,127}", clean))
    if not valid_fmt:
        return {
            "tier": "INVALID_FORMAT",
            "commercial_authorized": False,
            "provider_hint": "unknown",
            "key_digest_prefix": "",
        }
    digest_prefix = shake256_hex(clean.encode("utf-8"), 32)[:16]
    if upper.startswith("KPF432-TEAM-"):
        return {
            "tier": "TEAM_COMMERCIAL",
            "commercial_authorized": True,
            "provider_hint": "polar.sh",
            "key_digest_prefix": digest_prefix,
        }
    if upper.startswith("KPF432-ENT-"):
        return {
            "tier": "ENTERPRISE_SHIELD",
            "commercial_authorized": True,
            "provider_hint": "polar.sh",
            "key_digest_prefix": digest_prefix,
        }
    return {
        "tier": "COMMERCIAL_LICENSE",
        "commercial_authorized": True,
        "provider_hint": "creem.io/commercial",
        "key_digest_prefix": digest_prefix,
    }


def render_cirg_badge_svg(score: float, posture: str) -> str:
    """Renders a self-contained SVG badge for project READMEs linking to KPF-432."""
    sc = round(float(score), 1)
    sc_str = str(int(sc)) if sc.is_integer() else f"{sc:.1f}"
    short_map = {
        "POLYPHONIC_MULTI_BASIS_READY": ("POLYPHONIC", "#2ea043"),
        "HYBRID_TRANSITION_PARTIAL": ("HYBRID", "#d4af37"),
        "LATTICE_MONOCULTURE_RISK": ("MONOCULTURE", "#d29922"),
        "CLASSICAL_ONLY_QUANTUM_EXPOSED": ("CLASSICAL RISK", "#cf222e"),
        "SINGLE_NON_LATTICE_PQC": ("SINGLE PQC", "#d4af37"),
        "SYMMETRIC_OR_NON_CRYPTO": ("SYMMETRIC", "#57606a"),
    }
    label_txt, accent = short_map.get(str(posture or ""), ("AUDITED", "#d4af37"))
    right_txt = f"{sc_str}/100 {label_txt}"
    left_w = 104
    right_w = max(112, 16 + len(right_txt) * 7)
    total_w = left_w + right_w
    left_x = left_w // 2
    right_x = left_w + (right_w // 2)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="22" role="img" '
        f'aria-label="KPF-432 CIRG Diversity: {right_txt}">'
        f'<title>KPF-432 CIRG Algorithm Diversity: {right_txt}</title>'
        f'<rect width="{left_w}" height="22" rx="4" fill="#111214"/>'
        f'<rect x="{left_w - 4}" width="{right_w + 4}" height="22" rx="4" fill="{accent}"/>'
        f'<rect x="{left_w - 4}" width="4" height="22" fill="#111214"/>'
        f'<g font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700" text-anchor="middle">'
        f'<text x="{left_x}" y="15" fill="#f8f6f0">KPF-432 CIRG</text>'
        f'<text x="{right_x}" y="15" fill="#111214">{right_txt}</text>'
        f'</g></svg>\n'
    )


def _format_regulatory_mapping_lines(report: Dict[str, Any], profile: str = "global", lang: str = "en") -> List[str]:
    """Appends Czech NÚKIB / ZKB and EU NIS2 regulatory mapping table when requested."""
    if profile == "global" and lang == "en":
        return []
    score = float(report.get("diversity_score", 0.0))
    mono = bool(report.get("lattice_monoculture_risk", False))
    classical = bool(report.get("classical_exposure_risk", False))
    poly = bool(report.get("polyphonic_hybrid_ready", False))
    hyg_clean = bool((report.get("hygiene") or {}).get("clean", True))
    hybrid_kex = bool((report.get("infrastructure") or {}).get("hybrid_pqc_kex_detected", False))
    if lang == "cs":
        return [
            "",
            "## Mapování shody: NÚKIB / ZKB & EU NIS2",
            "",
            "| Oblast / Opatření | Technický stav (offline audit KPF-432) |",
            "| :--- | :--- |",
            f"| **EU NIS2 čl. 21(2)(h) / ZKB** (Kryptografické prostředky) | Skóre rozmanitosti **{score}/100**, polyfonní hybrid=`{poly}`, monokultura mřížek=`{mono}` |",
            f"| **NÚKIB / PQC Krypto-agilita** (horizont TLS/Chrome 2027) | Klasické kvantové riziko=`{classical}`, hybridní PQC KEX=`{hybrid_kex}` |",
            f"| **EU NIS2 čl. 21(2)(d)** (Dodavatelský řetězec & hygiena kódu) | Unicode/BiDi hygiena čistá=`{hyg_clean}` |",
            "| **Suverenita auditu** (Zero-Cloud / Zero-Telemetry) | 100% lokální běh bez odesílání zdrojových kódů mimo perimetr organizace |",
            "",
            "> **Poznámka:** Technický důkazní artefakt pro interní CISO/auditní přezkum (nenahrazuje formální právní certifikaci NÚKIB).",
        ]
    return [
        "",
        "## Regulatory Mapping: EU NIS2 & Czech NÚKIB / ZKB",
        "",
        "| Control Area | Technical Evidence (offline KPF-432 audit) |",
        "| :--- | :--- |",
        f"| **EU NIS2 Art. 21(2)(h) / CZ ZKB** (Cryptographic controls) | Diversity score **{score}/100**, polyphonic hybrid=`{poly}`, lattice monoculture=`{mono}` |",
        f"| **NÚKIB / PQC Crypto-Agility** (TLS/Chrome Mar 2027 horizon) | Classical quantum exposure=`{classical}`, hybrid PQC KEX=`{hybrid_kex}` |",
        f"| **EU NIS2 Art. 21(2)(d)** (Supply-chain & code hygiene) | Unicode/BiDi hygiene clean=`{hyg_clean}` |",
        "| **Audit Sovereignty** (Zero-Cloud / Zero-Telemetry) | 100% local execution; source code and configs never leave perimeter |",
        "",
        "> **Note:** Technical evidence artifact for internal CISO/auditor review (does not replace formal legal NÚKIB certification).",
    ]


def format_compliance_certificate_md(
    report: Dict[str, Any],
    license_info: Dict[str, Any],
    profile: str = "global",
    lang: str = "en",
) -> str:
    """Builds a clean Markdown CIRG Algorithm Diversity, Perimeter & Hygiene Certificate sealed with SHAKE256."""
    canonical_digest = shake256_hex(json.dumps(report, sort_keys=True, ensure_ascii=False), 32)
    hygiene = report.get("hygiene") or {}
    infra = report.get("infrastructure") or {}
    mig = report.get("migration") or {}
    ratchet = report.get("ratchet")
    title_line = (
        "# KPF-432 Certifikát krypto-rozmanitosti, perimetru a hygieny (NÚKIB / ZKB • EU NIS2)"
        if lang == "cs"
        else "# KPF-432 CIRG Algorithm Diversity, Perimeter & Hygiene Certificate"
    )
    lines = [
        title_line,
        "",
        f"- **Target:** `{report.get('target', '')}` (`scoring_basis`: `{report.get('scoring_basis', 'code_and_manifests')}`)",
        f"- **Diversity Score (0-100):** **{report.get('diversity_score', 0.0)}**",
        f"- **Cryptographic Posture:** `{report.get('posture', '')}`",
        f"- **Migration Maturity Tier:** `{mig.get('current_tier', 'N/A')}` (`mode={mig.get('policy_mode', 'observe')}`, `policy_passed={mig.get('policy_passed', True)}`)",
        f"- **Infrastructure Perimeter:** `files={infra.get('infra_files_scanned', 0)}`, `critical={infra.get('critical_count', 0)}`, `warnings={infra.get('warning_count', 0)}`, `hybrid_pqc_kex={infra.get('hybrid_pqc_kex_detected', False)}`",
        f"- **Lattice Monoculture Risk:** `{report.get('lattice_monoculture_risk', False)}`",
        f"- **Classical Quantum Exposure:** `{report.get('classical_exposure_risk', False)}`",
        f"- **Polyphonic Hybrid Ready:** `{report.get('polyphonic_hybrid_ready', False)}`",
        f"- **Unicode / BiDi Hygiene (CVE-2021-42574):** `clean={hygiene.get('clean', True)}` (`errors={hygiene.get('error_count', 0)}`, `warnings={hygiene.get('warning_count', 0)}`)",
        f"- **License Tier:** `{license_info.get('tier', 'OPEN_SOURCE_CORE')}` (Commercial Authorized: `{license_info.get('commercial_authorized', False)}`)",
        f"- **Report Seal (SHAKE256-256):** `{canonical_digest}`",
        "",
    ]
    if isinstance(ratchet, dict):
        lines.extend([
            "## Ratchet Baseline Diff",
            "",
            f"- **Ratchet Passed:** `{ratchet.get('ratchet_passed', True)}` (`new_findings={ratchet.get('new_findings_count', 0)}`, `resolved={ratchet.get('resolved_count', 0)}`, `unchanged={ratchet.get('unchanged_count', 0)}`, `score_delta={ratchet.get('score_delta', 0.0):+}`)",
            "",
        ])
    lines.extend([
        "## Detected Cryptographic Families",
        "",
        "| Family | Detected | Algorithms |",
        "| :--- | :---: | :--- |",
    ])
    families = report.get("families") or {}
    for fam in (
        "STRUCTURED_LATTICE_PQC",
        "HASH_BASED_PQC",
        "CODE_OR_UNSTRUCTURED_PQC",
        "QUANTUM_SAFE_SYMMETRIC",
        "CLASSICAL_ASYMMETRIC",
    ):
        info = families.get(fam) or {}
        det = "YES" if info.get("detected") else "NO"
        algos = ", ".join(f"{k} ({v})" for k, v in (info.get("algorithms") or {}).items()) or "none"
        lines.append(f"| `{fam}` | `{det}` | {algos} |")
    steps = mig.get("recommended_steps") or []
    probes = report.get("tls_probes") or []
    if probes:
        lines.extend([
            "",
            "## Live TLS Endpoint Probes",
            "",
            "| Endpoint | TLS | Cert | Edge / CDN | Risk |",
            "| :--- | :---: | :--- | :--- | :---: |",
        ])
        for pr in probes:
            ep = f"`{pr.get('host', '')}:{pr.get('port', 443)}`"
            tls_v = str(pr.get("tls_version") or ("ERR" if not pr.get("connected") else "unknown"))
            cert_d = str(pr.get("cert_detail") or pr.get("error") or "-")
            edge_d = str(pr.get("edge_provider") or "self-hosted")
            risk_d = str(pr.get("risk_level") or "UNKNOWN")
            lines.append(f"| {ep} | `{tls_v}` | {cert_d} | {edge_d} | `{risk_d}` |")
    if steps:
        lines.extend(["", "## Recommended Migration Steps", ""])
        for st_line in steps:
            lines.append(f"- {st_line}")
    lines.extend(_format_regulatory_mapping_lines(report, profile=profile, lang=lang))
    lines.extend(["", f"Generated offline with zero external dependencies by KPF-432 v{VERSION} (SHAKE256).", ""])
    return "\n".join(lines)


# =============================================================================
# LIVE TLS ENDPOINT PROBE (STDLIB SSL + DER X.509 + EDGE/CDN ATTRIBUTION)
# =============================================================================

def _normalize_probe_target(target: str) -> Tuple[str, int]:
    raw = str(target or "").strip()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0].split("?", 1)[0].strip()
    if raw.startswith("[") and "]" in raw:
        host_part, rest = raw[1:].split("]", 1)
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 443
        return host_part, port
    if ":" in raw and raw.count(":") == 1:
        h, p = raw.rsplit(":", 1)
        if p.isdigit():
            return h.strip(), int(p)
    return raw, 443


def _classify_edge_provider(headers_map: Dict[str, str], issuer_org: str) -> Tuple[str, bool]:
    low_h = {str(k).lower(): str(v).lower() for k, v in (headers_map or {}).items()}
    server = low_h.get("server", "")
    issuer_low = str(issuer_org or "").lower()
    if "cf-ray" in low_h or "cloudflare" in server or "cloudflare" in issuer_low:
        return "Cloudflare (managed CDN edge)", True
    if "fastly" in server or "fastly" in low_h.get("x-served-by", "") or "fastly" in low_h.get("via", ""):
        return "Fastly (managed CDN edge)", True
    if "akamai" in server or "akamai" in low_h.get("x-akamai-transformed", ""):
        return "Akamai (managed CDN edge)", True
    if "x-amz-cf-id" in low_h or "cloudfront" in low_h.get("via", ""):
        return "AWS CloudFront (managed CDN edge)", True
    if server in ("gws", "sffe", "gse") or "google" in issuer_low:
        return "Google Edge", True
    return "self-hosted / origin", False


def _parse_cert_expiry_days(peer_cert_dict: Optional[Dict[str, Any]]) -> Optional[int]:
    if not isinstance(peer_cert_dict, dict):
        return None
    not_after = peer_cert_dict.get("notAfter")
    if not not_after:
        return None
    try:
        exp_ts = ssl.cert_time_to_seconds(str(not_after))
        now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
        return int((exp_ts - now_ts) // 86400)
    except Exception:
        return None


def _extract_issuer_org(peer_cert_dict: Optional[Dict[str, Any]]) -> str:
    if not isinstance(peer_cert_dict, dict):
        return ""
    for rdn in peer_cert_dict.get("issuer") or ():
        for k, v in rdn:
            if k in ("organizationName", "commonName"):
                return str(v)
    return ""


_TLS13_HYBRID_PQC_GROUPS: Dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
_TLS13_ALL_KEX_GROUP_NAMES: Dict[int, str] = {
    **_TLS13_HYBRID_PQC_GROUPS,
    0x001D: "X25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x001E: "X448",
}


def _parse_tls13_server_hello_group(data: bytes) -> Dict[str, Any]:
    """Parse an RFC 8446 ServerHello / HelloRetryRequest record and extract selected key_share group."""
    if len(data) < 44 or data[0] != 22 or data[5] != 2:
        return {"probed": False, "hrr": False, "group_hex": None, "pqc_kex_group": None, "hybrid_pqc_kex_negotiated": False}
    srv_random = data[11:43]
    hrr_magic = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
    is_hrr = (srv_random == hrr_magic)
    pos = 43
    if pos >= len(data):
        return {"probed": False, "hrr": is_hrr, "group_hex": None, "pqc_kex_group": None, "hybrid_pqc_kex_negotiated": False}
    sid_len = data[pos]
    pos += 1 + sid_len
    if pos + 5 > len(data):
        return {"probed": True, "hrr": is_hrr, "group_hex": None, "pqc_kex_group": None, "hybrid_pqc_kex_negotiated": False}
    pos += 3  # cipher_suite (2) + compression (1)
    ext_len = struct.unpack("!H", data[pos:pos + 2])[0]
    pos += 2
    end = min(len(data), pos + ext_len)
    chosen_group: Optional[int] = None
    while pos + 4 <= end:
        et, el = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        if pos + el > end:
            break
        ed = data[pos:pos + el]
        pos += el
        if et == 0x0033 and len(ed) >= 2:
            chosen_group = struct.unpack("!H", ed[:2])[0]
    group_name = _TLS13_ALL_KEX_GROUP_NAMES.get(chosen_group, hex(chosen_group)) if chosen_group is not None else None
    is_hybrid = bool(chosen_group in _TLS13_HYBRID_PQC_GROUPS)
    return {
        "probed": True,
        "hrr": is_hrr,
        "group_hex": hex(chosen_group) if chosen_group is not None else None,
        "pqc_kex_group": group_name,
        "hybrid_pqc_kex_negotiated": is_hybrid,
    }


def _probe_tls13_pqc_kex(host: str, port: int = 443, timeout: float = 4.0) -> Dict[str, Any]:
    """Wire-level RFC 8446 TLS 1.3 hybrid PQC key-exchange prober independent of local OpenSSL."""
    empty = {"probed": False, "hrr": False, "group_hex": None, "pqc_kex_group": None, "hybrid_pqc_kex_negotiated": False}
    try:
        sni = host.encode("ascii", errors="ignore")
        ext_sni = struct.pack("!HHHBH", 0x0000, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
        ext_ver = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
        groups = (0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D, 0x0017)
        g_bytes = b"".join(struct.pack("!H", g) for g in groups)
        ext_grp = struct.pack("!HHH", 0x000A, len(g_bytes) + 2, len(g_bytes)) + g_bytes
        sig_algs = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
        sa_bytes = b"".join(struct.pack("!H", s) for s in sig_algs)
        ext_sa = struct.pack("!HHH", 0x000D, len(sa_bytes) + 2, len(sa_bytes)) + sa_bytes
        # Empty key_share list triggers RFC 8446 Sec 4.1.4 HelloRetryRequest naming server's preferred group
        ext_ks = struct.pack("!HHH", 0x0033, 2, 0)
        exts = ext_sni + ext_ver + ext_grp + ext_sa + ext_ks
        ciphers = struct.pack("!HHHH", 6, 0x1302, 0x1301, 0x1303)
        body = (
            struct.pack("!H", 0x0303)
            + (b"\x42" * 32)
            + b"\x20"
            + (b"\x11" * 32)
            + ciphers
            + b"\x01\x00"
            + struct.pack("!H", len(exts))
            + exts
        )
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        rec = struct.pack("!BHH", 22, 0x0301, len(hs)) + hs
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(rec)
            data = sock.recv(4096)
        return _parse_tls13_server_hello_group(data)
    except Exception:
        return empty


def _fetch_tls12_cert_chain(host: str, port: int = 443, timeout: float = 4.0) -> List[bytes]:
    """Extract full X.509 DER certificate chain via fast wire-level TLS 1.2 handshake (Python <3.13 fallback)."""
    try:
        sni = host.encode("ascii", errors="ignore")
        ext_sni = struct.pack("!HHHBH", 0x0000, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
        groups = (0x001D, 0x0017, 0x0018, 0x0019)
        g_b = b"".join(struct.pack("!H", g) for g in groups)
        ext_grp = struct.pack("!HHH", 0x000A, len(g_b) + 2, len(g_b)) + g_b
        ext_ecpf = struct.pack("!HHBB", 0x000B, 2, 1, 0)
        sa = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0601)
        sa_b = b"".join(struct.pack("!H", s) for s in sa)
        ext_sa = struct.pack("!HHH", 0x000D, len(sa_b) + 2, len(sa_b)) + sa_b
        exts = ext_sni + ext_grp + ext_ecpf + ext_sa
        ciphers = (0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0x009C, 0x009D)
        c_b = struct.pack("!H", len(ciphers) * 2) + b"".join(struct.pack("!H", c) for c in ciphers)
        body = (
            struct.pack("!H", 0x0303)
            + (b"\x33" * 32)
            + b"\x00"
            + c_b
            + b"\x01\x00"
            + struct.pack("!H", len(exts))
            + exts
        )
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        rec = struct.pack("!BHH", 22, 0x0301, len(hs)) + hs
        buf = b""
        certs: List[bytes] = []
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(rec)
            for _ in range(16):
                chunk = sock.recv(8192)
                if not chunk:
                    break
                buf += chunk
                hs_stream = b""
                pos = 0
                while pos + 5 <= len(buf):
                    rtype, _rver, rlen = struct.unpack("!BHH", buf[pos:pos + 5])
                    pos += 5
                    if pos + rlen > len(buf):
                        break
                    if rtype == 22:
                        hs_stream += buf[pos:pos + rlen]
                    pos += rlen
                hpos = 0
                found_done = False
                while hpos + 4 <= len(hs_stream):
                    htype = hs_stream[hpos]
                    hlen = int.from_bytes(hs_stream[hpos + 1:hpos + 4], "big")
                    hpos += 4
                    if hpos + hlen > len(hs_stream):
                        break
                    hbody = hs_stream[hpos:hpos + hlen]
                    hpos += hlen
                    if htype == 11 and len(hbody) >= 3:
                        total_len = int.from_bytes(hbody[:3], "big")
                        cpos = 3
                        cend = min(len(hbody), 3 + total_len)
                        parsed: List[bytes] = []
                        while cpos + 3 <= cend:
                            clen = int.from_bytes(hbody[cpos:cpos + 3], "big")
                            cpos += 3
                            if cpos + clen <= cend:
                                parsed.append(hbody[cpos:cpos + clen])
                            cpos += clen
                        if parsed:
                            certs = parsed
                            found_done = True
                            break
                    elif htype == 14:
                        found_done = True
                        break
                if found_done or len(buf) > 32768:
                    break
        return certs
    except Exception:
        return []


def _analyze_tls_probe_result(
    host: str,
    port: int,
    *,
    tls_version: Optional[str],
    cipher_tuple: Optional[Tuple[Any, ...]],
    der_cert: Optional[bytes],
    peer_cert_dict: Optional[Dict[str, Any]],
    headers_map: Optional[Dict[str, str]],
    cert_verified: bool,
    verify_error: str = "",
    error: str = "",
    chain_ders: Optional[Sequence[bytes]] = None,
    pqc_kex_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Analyze a captured TLS handshake & X.509 DER certificate purely in Python stdlib."""
    kex_meta = pqc_kex_info if isinstance(pqc_kex_info, dict) else {}
    pqc_kex_group = kex_meta.get("pqc_kex_group")
    hybrid_pqc_kex_negotiated = bool(kex_meta.get("hybrid_pqc_kex_negotiated"))
    if error and not der_cert and not tls_version:
        return {
            "host": host,
            "port": port,
            "connected": False,
            "tls_version": None,
            "cipher_name": None,
            "cipher_bits": None,
            "cert_verified": False,
            "verify_error": verify_error,
            "cert_detail": "",
            "cert_rsa_bits": None,
            "cert_pqc_ready": False,
            "leaf_p256_detected": False,
            "chrome_mar2027_p256_exposed": False,
            "chain_certs_inspected": 0,
            "chain_p256_ca_detected": False,
            "pqc_kex_group": None,
            "hybrid_pqc_kex_negotiated": False,
            "days_until_expiry": None,
            "issuer_org": "",
            "edge_provider": "unreachable",
            "is_managed_cdn": False,
            "client_openssl_version": ssl.OPENSSL_VERSION,
            "risk_level": "HIGH",
            "error": error,
            "findings": [{
                "rule_id": "KPF-PROBE-UNREACHABLE",
                "severity": "warning",
                "category": "TLS_PROBE",
                "message": f"Unable to complete TLS handshake with {host}:{port}: {error}",
            }],
        }

    cipher_name = str(cipher_tuple[0]) if cipher_tuple and len(cipher_tuple) >= 1 else ""
    cipher_bits = int(cipher_tuple[2]) if cipher_tuple and len(cipher_tuple) >= 3 and cipher_tuple[2] else None
    der_info = _walk_der_oids_and_rsa_bits(der_cert) if der_cert else {"oids": [], "rsa_bits": None}
    oids = der_info["oids"]
    rsa_bits = der_info["rsa_bits"]
    leaf_p256 = ("1.2.840.10045.3.1.7" in oids)

    norm_chain: List[bytes] = [
        bytes(c) for c in (chain_ders or ()) if isinstance(c, (bytes, bytearray)) and len(c) >= 12
    ]
    chain_p256_ca = False
    for idx_c, c_bytes in enumerate(norm_chain):
        if idx_c == 0 and der_cert and c_bytes == der_cert:
            continue
        if der_cert and c_bytes == der_cert:
            continue
        ca_info = _walk_der_oids_and_rsa_bits(c_bytes)
        if "1.2.840.10045.3.1.7" in (ca_info.get("oids") or []):
            chain_p256_ca = True
            break
    chain_certs_inspected = max(len(norm_chain), 1 if der_cert else 0)
    # Google Chrome March 15, 2027 P-256 distrust applies strictly to CA certs in chain, not subscriber leaves
    chrome_p256_exposed = bool(chain_p256_ca)
    matched = [_X509_OID_MAP[o] for o in oids if o in _X509_OID_MAP]
    alg_names = [m[0] for m in matched]
    labels = [m[2] for m in matched]
    has_rsa = any(a.startswith("RSA") for a in alg_names)
    has_sha1 = "RSA_SHA1" in alg_names
    pqc_labels = [lbl for _, fam, lbl in matched if fam in ("STRUCTURED_LATTICE_PQC", "HASH_BASED_PQC")]
    ecc_labels = [lbl for a, fam, lbl in matched if fam == "CLASSICAL_ASYMMETRIC" and not a.startswith("RSA")]

    if pqc_labels:
        cert_detail = f"PQC ({', '.join(pqc_labels)})"
    elif has_rsa:
        cert_detail = f"RSA-{rsa_bits}" if rsa_bits else "RSA"
    elif ecc_labels:
        cert_detail = f"ECC ({ecc_labels[-1]})"
    else:
        cert_detail = "unknown"

    days_left = _parse_cert_expiry_days(peer_cert_dict)
    issuer_org = _extract_issuer_org(peer_cert_dict)
    edge_provider, is_managed_cdn = _classify_edge_provider(headers_map or {}, issuer_org)

    findings: List[Dict[str, str]] = []
    if not cert_verified:
        findings.append({
            "rule_id": "KPF-PROBE-CERT-UNVERIFIED",
            "severity": "error",
            "category": "TLS_PROBE",
            "message": f"Certificate verification failed on {host}:{port}: {verify_error or 'untrusted chain'}",
        })
    if days_left is not None and days_left < 0:
        findings.append({
            "rule_id": "KPF-PROBE-CERT-EXPIRED",
            "severity": "error",
            "category": "TLS_PROBE",
            "message": f"X.509 certificate expired {-days_left} days ago on {host}:{port}",
        })
    if tls_version in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"):
        findings.append({
            "rule_id": "KPF-PROBE-TLS-LEGACY",
            "severity": "error",
            "category": "TLS_PROBE",
            "message": f"Deprecated protocol {tls_version} negotiated on {host}:{port}",
        })
    elif tls_version == "TLSv1.2":
        findings.append({
            "rule_id": "KPF-PROBE-TLS12-ONLY",
            "severity": "warning",
            "category": "TLS_PROBE",
            "message": f"{host}:{port} negotiated TLSv1.2 without TLSv1.3 (required for hybrid PQC KEX)",
        })

    if has_sha1:
        findings.append({
            "rule_id": "KPF-PROBE-CERT-SHA1",
            "severity": "error",
            "category": "TLS_PROBE",
            "message": f"Live certificate on {host}:{port} uses broken SHA-1 RSA signature",
        })
    if has_rsa and rsa_bits is not None and rsa_bits < 2048:
        findings.append({
            "rule_id": "KPF-PROBE-CERT-RSA-WEAK",
            "severity": "error",
            "category": "TLS_PROBE",
            "message": f"Live certificate on {host}:{port} uses weak {rsa_bits}-bit RSA modulus",
        })
    elif not pqc_labels and (has_rsa or ecc_labels):
        leaf_sev = "note" if hybrid_pqc_kex_negotiated else "warning"
        findings.append({
            "rule_id": "KPF-PROBE-CERT-CLASSICAL",
            "severity": leaf_sev,
            "category": "TLS_PROBE",
            "message": f"Live leaf certificate on {host}:{port} uses classical {cert_detail} (Shor-exposed)",
        })
    if hybrid_pqc_kex_negotiated and pqc_kex_group:
        findings.append({
            "rule_id": "KPF-PROBE-PQC-KEX-ACTIVE",
            "severity": "note",
            "category": "TLS_PROBE",
            "message": f"{host}:{port} negotiates hybrid post-quantum key exchange ({pqc_kex_group})",
        })
    elif tls_version == "TLSv1.3" and kex_meta.get("probed") and not hybrid_pqc_kex_negotiated:
        findings.append({
            "rule_id": "KPF-PROBE-PQC-KEX-MISSING",
            "severity": "warning",
            "category": "TLS_PROBE",
            "message": f"{host}:{port} supports TLSv1.3 ({pqc_kex_group or 'classical'}) without hybrid ML-KEM key exchange",
        })
    if chain_p256_ca:
        findings.append({
            "rule_id": "KPF-PROBE-CA-ECDSA-P256-MAR2027",
            "severity": "error",
            "category": "TLS_PROBE",
            "message": (
                f"Intermediate or root CA certificate in TLS chain on {host}:{port} uses ECDSA P-256 "
                f"(secp256r1), targeted by Google Chrome March 15, 2027 CA distrust & Mozilla phase-out"
            ),
        })
    if pqc_labels:
        findings.append({
            "rule_id": "KPF-PROBE-CERT-PQC-READY",
            "severity": "note",
            "category": "TLS_PROBE",
            "message": f"Live PQC certificate OID active on {host}:{port}: {', '.join(pqc_labels)}",
        })
    if is_managed_cdn and tls_version == "TLSv1.3":
        findings.append({
            "rule_id": "KPF-PROBE-CDN-EDGE-ONLY",
            "severity": "note",
            "category": "TLS_PROBE",
            "message": f"{host}:{port} is fronted by {edge_provider}; verify origin server & internal East-West TLS separately",
        })

    severities = {f["severity"] for f in findings}
    if "error" in severities:
        risk_level = "CRITICAL"
    elif "warning" in severities:
        risk_level = "MODERATE" if tls_version == "TLSv1.3" else "HIGH"
    else:
        risk_level = "LOW"

    return {
        "host": host,
        "port": port,
        "connected": True,
        "tls_version": tls_version,
        "cipher_name": cipher_name,
        "cipher_bits": cipher_bits,
        "cert_verified": cert_verified,
        "verify_error": verify_error,
        "cert_detail": cert_detail,
        "cert_rsa_bits": rsa_bits,
        "cert_pqc_ready": bool(pqc_labels),
        "leaf_p256_detected": bool(leaf_p256),
        "chrome_mar2027_p256_exposed": chrome_p256_exposed,
        "chain_certs_inspected": chain_certs_inspected,
        "chain_p256_ca_detected": chain_p256_ca,
        "pqc_kex_group": pqc_kex_group,
        "hybrid_pqc_kex_negotiated": hybrid_pqc_kex_negotiated,
        "cert_oids": labels,
        "days_until_expiry": days_left,
        "issuer_org": issuer_org,
        "edge_provider": edge_provider,
        "is_managed_cdn": is_managed_cdn,
        "client_openssl_version": ssl.OPENSSL_VERSION,
        "risk_level": risk_level,
        "error": "",
        "findings": findings,
    }


def _read_http_head_headers(ssock: ssl.SSLSocket, host: str) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    try:
        ssock.settimeout(2.0)
        ssock.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: KPF432-Probe/{VERSION}\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore"))
        chunks: List[bytes] = []
        total = 0
        while total < 8192:
            chunk = ssock.recv(2048)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if b"\r\n\r\n" in b"".join(chunks):
                break
        head_txt = b"".join(chunks).split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="ignore")
        for line in head_txt.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
    except Exception:
        pass
    return headers


def probe_tls_endpoint(target: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Probe a live TLS endpoint using stdlib ssl + pure-Python ASN.1 DER X.509 inspection."""
    host, port = _normalize_probe_target(target)
    if not host:
        return _analyze_tls_probe_result(
            "", port, tls_version=None, cipher_tuple=None, der_cert=None,
            peer_cert_dict=None, headers_map=None, cert_verified=False, error="EMPTY_HOST",
        )

    def _cert_to_der(c_obj: Any) -> Optional[bytes]:
        if isinstance(c_obj, (bytes, bytearray)):
            return bytes(c_obj)
        pb = getattr(c_obj, "public_bytes", None)
        if callable(pb):
            try:
                raw = pb()
                return bytes(raw) if isinstance(raw, (bytes, bytearray)) else None
            except Exception:
                return None
        return None

    def _connect(verify: bool) -> Tuple[Optional[str], Optional[Tuple[Any, ...]], Optional[bytes], Optional[Dict[str, Any]], Dict[str, str], List[bytes]]:
        ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                tls_v = ssock.version()
                ciph = ssock.cipher()
                der_c = ssock.getpeercert(binary_form=True)
                p_dict = ssock.getpeercert(binary_form=False) if verify else None
                hdrs = _read_http_head_headers(ssock, host)
                chain_fn = getattr(ssock, "get_verified_chain", None) if verify else getattr(ssock, "get_unverified_chain", None)
                chain_list: List[bytes] = []
                if callable(chain_fn):
                    try:
                        for item in chain_fn() or ():
                            b = _cert_to_der(item)
                            if b:
                                chain_list.append(b)
                    except Exception:
                        chain_list = []
                if der_c and not chain_list:
                    chain_list = [der_c]
                return tls_v, ciph, der_c, p_dict, hdrs, chain_list

    try:
        tls_v, ciph, der_c, p_dict, hdrs, chain_list = _connect(verify=True)
        if len(chain_list) <= 1:
            wire_chain = _fetch_tls12_cert_chain(host, port, timeout=min(timeout, 4.0))
            if len(wire_chain) > len(chain_list):
                chain_list = wire_chain
        kex_info = _probe_tls13_pqc_kex(host, port, timeout=min(timeout, 4.0)) if tls_v == "TLSv1.3" else None
        return _analyze_tls_probe_result(
            host, port, tls_version=tls_v, cipher_tuple=ciph, der_cert=der_c,
            peer_cert_dict=p_dict, headers_map=hdrs, cert_verified=True, chain_ders=chain_list,
            pqc_kex_info=kex_info,
        )
    except ssl.SSLCertVerificationError as ver_exc:
        try:
            tls_v, ciph, der_c, p_dict, hdrs, chain_list = _connect(verify=False)
            if len(chain_list) <= 1:
                wire_chain = _fetch_tls12_cert_chain(host, port, timeout=min(timeout, 4.0))
                if len(wire_chain) > len(chain_list):
                    chain_list = wire_chain
            kex_info = _probe_tls13_pqc_kex(host, port, timeout=min(timeout, 4.0)) if tls_v == "TLSv1.3" else None
            return _analyze_tls_probe_result(
                host, port, tls_version=tls_v, cipher_tuple=ciph, der_cert=der_c,
                peer_cert_dict=p_dict, headers_map=hdrs, cert_verified=False,
                verify_error=str(ver_exc), chain_ders=chain_list,
                pqc_kex_info=kex_info,
            )
        except Exception as exc2:
            return _analyze_tls_probe_result(
                host, port, tls_version=None, cipher_tuple=None, der_cert=None,
                peer_cert_dict=None, headers_map=None, cert_verified=False,
                verify_error=str(ver_exc), error=str(exc2),
            )
    except Exception as exc:
        return _analyze_tls_probe_result(
            host, port, tls_version=None, cipher_tuple=None, der_cert=None,
            peer_cert_dict=None, headers_map=None, cert_verified=False, error=str(exc),
        )


def _probe_targets_from_args(probes: Optional[Sequence[str]], probe_file: str, timeout: float) -> List[Dict[str, Any]]:
    targets: List[str] = []
    for item in probes or ():
        for tok in re.split(r"[\s,;]+", str(item or "").strip()):
            if tok and tok not in targets:
                targets.append(tok)
    if probe_file:
        pf = Path(probe_file)
        if pf.exists() and pf.is_file():
            for line in pf.read_text(encoding="utf-8", errors="ignore").splitlines():
                clean = line.split("#", 1)[0].strip()
                if clean and clean not in targets:
                    targets.append(clean)
    return [probe_tls_endpoint(t, timeout=timeout) for t in targets]


# =============================================================================
# SELF-CONTAINED EXECUTIVE HTML/PDF AUDIT REPORT (ZERO EXTERNAL ASSETS)
# =============================================================================

def render_holistic_radar_svg(holistic: Dict[str, Any], size: int = 340) -> str:
    """Render a zero-dependency W3C SVG 8-axis Holistic Resilience Radar (Avalon.Veritas Kintsugi Canon)."""
    axes = holistic.get("axes") or {}
    axis_meta = [
        ("mathematical_foundation", "Math Basis", 0.0, -16.0, "middle"),
        ("live_perimeter", "Perimeter", 12.0, -8.0, "start"),
        ("inventory_visibility", "Inventory", 14.0, 4.0, "start"),
        ("crypto_agility", "Agility", 12.0, 12.0, "start"),
        ("code_and_prompt_hygiene", "Hygiene", 0.0, 20.0, "middle"),
        ("defensive_sovereignty", "Sovereignty", -12.0, 12.0, "end"),
        ("provenance_and_license_integrity", "Provenance", -14.0, 4.0, "end"),
        ("information_and_claim_hygiene", "Claim Clarity", -12.0, -8.0, "end"),
    ]
    cx, cy, max_r = 210.0, 180.0, 94.0
    n_axes = len(axis_meta)
    step_deg = 360.0 / float(n_axes)
    rings_svg: List[str] = []
    for pct in (0.25, 0.5, 0.75, 1.0):
        r = max_r * pct
        pts = []
        for idx in range(n_axes):
            ang = math.radians(-90.0 + idx * step_deg)
            pts.append(f"{cx + r * math.cos(ang):.1f},{cy + r * math.sin(ang):.1f}")
        rings_svg.append(
            f'<polygon points="{" ".join(pts)}" fill="none" stroke="rgba(212,175,55,0.22)" stroke-width="1"/>'
        )

    spokes_svg: List[str] = []
    poly_pts: List[str] = []
    dots_svg: List[str] = []
    labels_svg: List[str] = []
    for idx, (key, short_lbl, dx_off, dy_off, anchor) in enumerate(axis_meta):
        val = max(0.0, min(100.0, float(axes.get(key, 0.0))))
        ang = math.radians(-90.0 + idx * step_deg)
        ox = cx + max_r * math.cos(ang)
        oy = cy + max_r * math.sin(ang)
        spokes_svg.append(
            f'<line x1="{cx:.1f}" y1="{cy:.1f}" x2="{ox:.1f}" y2="{oy:.1f}" stroke="rgba(212,175,55,0.20)" stroke-width="1"/>'
        )
        pr = max_r * (val / 100.0)
        vx = cx + pr * math.cos(ang)
        vy = cy + pr * math.sin(ang)
        poly_pts.append(f"{vx:.1f},{vy:.1f}")
        dot_color = "#6CA98B" if val >= 75.0 else ("#D4AF37" if val >= 50.0 else "#C98A4B")
        dots_svg.append(
            f'<circle cx="{vx:.1f}" cy="{vy:.1f}" r="4.5" fill="{dot_color}" stroke="#0B0C10" stroke-width="1.5"/>'
        )
        lx = cx + (max_r + 20.0) * math.cos(ang) + dx_off
        ly = cy + (max_r + 20.0) * math.sin(ang) + dy_off
        labels_svg.append(
            f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="{anchor}" fill="#F8F6F0" font-size="10.5" font-weight="600">'
            f'{html.escape(short_lbl)} ({int(round(val))})</text>'
        )

    h_idx = float(holistic.get("harmonic_resilience_index") or 0.0)
    w_px = int(round(size * (420.0 / 360.0)))
    return (
        f'<svg id="kpf432-holistic-radar-svg" width="{w_px}" height="{int(size)}" viewBox="0 0 420 360" '
        'role="img" aria-label="KPF-432 8-Axis Holistic Resilience Radar">'
        '<rect x="2" y="2" width="416" height="356" rx="16" fill="#0B0C10" stroke="rgba(212,175,55,0.38)" stroke-width="1.5"/>'
        + "".join(rings_svg)
        + "".join(spokes_svg)
        + f'<polygon points="{" ".join(poly_pts)}" fill="rgba(212,175,55,0.24)" stroke="#D4AF37" stroke-width="2.2" stroke-linejoin="round"/>'
        + "".join(dots_svg)
        + "".join(labels_svg)
        + f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="22" fill="rgba(11,12,16,0.92)" stroke="#D4AF37" stroke-width="1.2"/>'
        + f'<text x="{cx:.1f}" y="{cy - 2:.1f}" text-anchor="middle" fill="#D4AF37" font-size="12.5" font-weight="700">{int(round(h_idx))}</text>'
        + f'<text x="{cx:.1f}" y="{cy + 11:.1f}" text-anchor="middle" fill="#B5B0A2" font-size="7.5" letter-spacing="0.06em">HARMONIC</text>'
        '</svg>'
    )


def render_executive_html_report(
    report: Dict[str, Any],
    license_info: Optional[Dict[str, Any]] = None,
) -> str:
    """Render a self-contained, print-ready Executive HTML/PDF PQC & Perimeter Audit Report."""
    e = html.escape
    score = float(report.get("diversity_score", 0.0))
    score_int = int(round(score))
    posture = str(report.get("posture") or "SYMMETRIC_OR_NON_CRYPTO")
    target = str(report.get("target") or "live-tls-probe")
    mig = report.get("migration") or {}
    infra = report.get("infrastructure") or {}
    hygiene = report.get("hygiene") or {}
    ratchet = report.get("ratchet")
    probes = report.get("tls_probes") or []
    lic = license_info or report.get("license") or {"tier": "OPEN_SOURCE_CORE", "commercial_authorized": False}
    holistic = report.get("holistic_radar") or evaluate_holistic_resilience_radar(
        report,
        ratchet=ratchet if isinstance(ratchet, dict) else None,
    )
    radar_svg = render_holistic_radar_svg(holistic, size=320)

    canonical_digest = shake256_hex(json.dumps(report, sort_keys=True, ensure_ascii=False), 32)
    accent = "#6CA98B" if score >= 80 else ("#C98A4B" if score >= 50 else "#B05454")
    circ = 263.89
    dash = max(0.0, min(circ, circ * (1.0 - max(0.0, min(100.0, score)) / 100.0)))

    probe_rows = ""
    if probes:
        rows = []
        for pr in probes:
            r_lvl = str(pr.get("risk_level") or "HIGH")
            badge_cls = "ok" if r_lvl == "LOW" else ("warn" if r_lvl in ("MODERATE", "HIGH") else "err")
            exp_txt = f"{pr['days_until_expiry']}d" if pr.get("days_until_expiry") is not None else "-"
            kex_grp = str(pr.get("pqc_kex_group") or "-")
            kex_cls = "ok" if pr.get("hybrid_pqc_kex_negotiated") else ("warn" if kex_grp != "-" else "muted")
            rows.append(
                f"<tr><td><code>{e(str(pr.get('host', '')))}:{e(str(pr.get('port', 443)))}</code></td>"
                f"<td><code>{e(str(pr.get('tls_version') or ('ERR' if not pr.get('connected') else 'unknown')))}</code></td>"
                f"<td><span class='pill {kex_cls}'>{e(kex_grp)}</span></td>"
                f"<td><code>{e(str(pr.get('cert_detail') or pr.get('error') or '-'))}</code></td>"
                f"<td>{e(exp_txt)}</td>"
                f"<td>{e(str(pr.get('edge_provider') or '-'))}</td>"
                f"<td><span class='pill {badge_cls}'>{e(r_lvl)}</span></td></tr>"
            )
        probe_rows = (
            "<section class='card'><h2>Live TLS Endpoint Audit</h2>"
            "<table><thead><tr><th>Endpoint</th><th>TLS</th><th>PQC KEX</th><th>Certificate</th><th>Expiry</th><th>Edge / CDN</th><th>Risk</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></section>"
        )

    fam_rows = []
    families = report.get("families") or {}
    for fam in ("STRUCTURED_LATTICE_PQC", "HASH_BASED_PQC", "CODE_OR_UNSTRUCTURED_PQC", "QUANTUM_SAFE_SYMMETRIC", "CLASSICAL_ASYMMETRIC"):
        info = families.get(fam) or {}
        det = "YES" if info.get("detected") else "NO"
        algos = ", ".join(f"{k} ({v})" for k, v in (info.get("algorithms") or {}).items()) or "none"
        cls = "ok" if det == "YES" and fam != "CLASSICAL_ASYMMETRIC" else ("err" if det == "YES" and fam == "CLASSICAL_ASYMMETRIC" else "muted")
        fam_rows.append(f"<tr><td><code>{e(fam)}</code></td><td><span class='pill {cls}'>{e(det)}</span></td><td>{e(algos)}</td></tr>")

    inf_rows = []
    for inf in (infra.get("findings") or [])[:60]:
        sev = str(inf.get("severity") or "warning")
        cls = "err" if sev == "error" else ("warn" if sev == "warning" else "ok")
        inf_rows.append(
            f"<tr><td><span class='pill {cls}'>{e(sev.upper())}</span></td>"
            f"<td><code>{e(str(inf.get('rule_id') or ''))}</code></td>"
            f"<td><code>{e(str(inf.get('file') or ''))}:{e(str(inf.get('line', 1)))}</code></td>"
            f"<td>{e(str(inf.get('detail') or ''))}</td>"
            f"<td>{e(str(inf.get('message') or ''))}</td></tr>"
        )
    infra_section = (
        "<section class='card'><h2>Infrastructure Perimeter Findings</h2>"
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Detail</th><th>Finding</th></tr></thead>"
        f"<tbody>{''.join(inf_rows)}</tbody></table></section>"
        if inf_rows else ""
    )

    ratchet_html = ""
    if isinstance(ratchet, dict):
        r_ok = bool(ratchet.get("ratchet_passed", True))
        ratchet_html = (
            f"<section class='card'><h2>Progressive Ratchet Diff</h2>"
            f"<p><span class='pill {'ok' if r_ok else 'err'}'>{'RATCHET PASSED' if r_ok else 'REGRESSION BLOCKED'}</span> "
            f"&nbsp; New: <b>{int(ratchet.get('new_findings_count', 0))}</b> &bull; "
            f"Resolved: <b>{int(ratchet.get('resolved_count', 0))}</b> &bull; "
            f"Unchanged: <b>{int(ratchet.get('unchanged_count', 0))}</b> &bull; "
            f"Score Delta: <b>{float(ratchet.get('score_delta', 0.0)):+}</b></p></section>"
        )

    steps_li = "".join(f"<li>{e(str(s))}</li>" for s in (mig.get("recommended_steps") or ["Keep multi-basis PQC checks enabled in CI."]))
    hyg_val = "CLEAN" if hygiene.get("clean", True) else f"{int(hygiene.get('error_count', 0))} err / {int(hygiene.get('warning_count', 0))} warn"
    mig_mode_txt = f"{str(mig.get('policy_mode', 'observe')).upper()} ({'PASS' if mig.get('policy_passed', True) else 'BLOCKED'})"
    h_verdict = str(holistic.get("balance_verdict") or "UNKNOWN")
    h_idx = float(holistic.get("harmonic_resilience_index") or 0.0)
    h_spread = float(holistic.get("imbalance_spread") or 0.0)
    h_cls = "ok" if h_verdict == "HARMONIC_ALL_ROUND_READY" else ("warn" if h_verdict == "SKEWED_SPECIALIST_REBALANCE_NEEDED" else "err")
    dir_items = "".join(
        f"<li><span class='pill {'err' if d.get('priority') == 'P0' else ('warn' if d.get('priority') == 'P1' else 'ok')}'>{e(str(d.get('priority', 'P1')))}</span> "
        f"<code>{e(str(d.get('axis', '')))}</code> ({e(str(d.get('current_score', 0)))} &rarr; {e(str(d.get('target_score', 85)))}): "
        f"{e(str(d.get('agent_action', '')))}</li>"
        for d in (holistic.get("rebalance_directives") or [])
    )
    buckets = holistic.get("h1_2027_urgency_buckets") or {}
    b0 = len(buckets.get("TIER_0_IMMEDIATE_CRITICAL") or [])
    b1 = len(buckets.get("TIER_1_PRE_2027_H1") or [])
    b2 = len(buckets.get("TIER_2_MULTI_BASIS_ORTHOGONAL") or [])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KPF-432 PQC & Perimeter Audit Report — {e(target)}</title>
<style>
  :root{{--bg:#F8F6F0;--ink:#111214;--card:#FFFFFF;--border:rgba(155,116,27,.22);--gold:#D4AF37;--gold-deep:#9B741B;--ok:#1E6B47;--warn:#9A5D1F;--err:#8F3434;--muted:#58554E;--signal-still-sage:#6CA98B;--signal-calm-amber:#C98A4B;--ease-sovereign:cubic-bezier(0.22,1,0.36,1)}}
  *{{box-sizing:border-box}}
  :where(a:any-link,button,summary):focus-visible{{outline:3px solid var(--gold);outline-offset:3px}}
  body{{margin:0;padding:32px max(20px,env(safe-area-inset-left,0px));background:var(--bg);color:var(--ink);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;font-size:clamp(0.92rem,1vw,1rem);line-height:1.55}}
  .wrap{{max-width:1080px;margin:0 auto;container:report / inline-size}}
  .hero{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:20px;background:radial-gradient(circle at 85% 20%,rgba(212,175,55,.12),transparent 52%),#0B0C10;color:#F8F6F0;border-radius:16px;padding:24px 28px;border:1px solid rgba(212,175,55,.32)}}
  .hero h1{{margin:6px 0;font-size:clamp(1.25rem,2.4vw,1.65rem);letter-spacing:-.02em;text-wrap:balance}}
  .eyebrow-row{{display:inline-flex;align-items:center;gap:8px}}
  .eyebrow{{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#D4AF37;font-weight:700}}
  .meta{{font-size:13px;color:#B5B0A2}}
  .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin:18px 0}}
  .radar-grid{{display:grid;grid-template-columns:minmax(260px,340px) 1fr;gap:20px;align-items:center}}
  @media (max-width:740px){{.radar-grid{{grid-template-columns:1fr}}}}
  .dir-list{{margin:10px 0 0;padding-left:18px}}
  .dir-list li{{margin-bottom:8px}}
  .kpi{{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px 16px}}
  .kpi .lbl{{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}}
  .kpi .val{{font-size:16px;font-weight:700;margin-top:4px;overflow-wrap:anywhere}}
  .card{{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:18px 20px;margin-bottom:16px}}
  h2{{margin:0 0 12px;font-size:16px;border-bottom:1px solid var(--border);padding-bottom:8px;text-wrap:balance}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}}
  th{{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}}
  code{{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:#EFECE3;padding:1px 5px;border-radius:4px;overflow-wrap:anywhere}}
  .pill{{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700}}
  .pill.ok{{background:rgba(108,169,139,.18);color:var(--ok)}} .pill.warn{{background:rgba(201,138,75,.2);color:var(--warn)}}
  .pill.err{{background:rgba(176,84,84,.16);color:var(--err)}} .pill.muted{{background:#ECEAE2;color:var(--muted)}}
  .footer{{font-size:12px;color:var(--muted);text-align:center;margin-top:20px}}
  @media (prefers-reduced-motion:no-preference){{.card,.kpi{{transition:transform 200ms var(--ease-sovereign),border-color 200ms var(--ease-sovereign)}}}}
  @media print{{body{{background:#fff;padding:0}} .hero{{-webkit-print-color-adjust:exact;print-color-adjust:exact}} .card,.kpi{{break-inside:avoid}}}}
</style>
</head>
<body><div class="wrap">
  <header class="hero">
    <div>
      <div class="eyebrow-row">
        <svg width="24" height="24" viewBox="0 0 64 64" aria-hidden="true"><circle cx="32" cy="32" r="26" fill="none" stroke="#D4AF37" stroke-width="3"/><polygon points="32,10 51,21 51,43 32,54 13,43 13,21" fill="none" stroke="#F5DF96" stroke-width="2"/><polygon points="32,18 20,44 26,44 32,30 38,44 44,44" fill="#D4AF37"/></svg>
        <div class="eyebrow">KPF-432 v{e(VERSION)} &bull; Living Kintsugi PQC &amp; NIS2 Audit Report</div>
      </div>
      <h1>Target: {e(target)}</h1>
      <div class="meta">Posture: <b>{e(posture)}</b> &bull; Tier: <b>{e(str(mig.get('current_tier') or 'N/A'))}</b> &bull; SHAKE256 Seal: <code style="background:#23252a;color:#d4af37">{e(canonical_digest[:24])}...</code></div>
    </div>
    <svg width="108" height="108" viewBox="0 0 108 108" aria-label="Diversity Score">
      <circle cx="54" cy="54" r="42" fill="none" stroke="#2c2f36" stroke-width="10"/>
      <circle cx="54" cy="54" r="42" fill="none" stroke="{accent}" stroke-width="10" stroke-dasharray="{circ}" stroke-dashoffset="{dash:.2f}" stroke-linecap="round" transform="rotate(-90 54 54)"/>
      <text x="54" y="54" text-anchor="middle" dominant-baseline="central" fill="#f8f6f0" font-size="22" font-weight="700">{score_int}</text>
      <text x="54" y="74" text-anchor="middle" fill="#a0a4ad" font-size="9">/ 100</text>
    </svg>
  </header>
  <section class="grid">
    <div class="kpi"><div class="lbl">Migration Mode</div><div class="val">{e(mig_mode_txt)}</div></div>
    <div class="kpi"><div class="lbl">Harmonic Index</div><div class="val">{h_idx:.1f} / 100</div></div>
    <div class="kpi"><div class="lbl">Infra Perimeter</div><div class="val">{int(infra.get('critical_count', 0))} Critical / {int(infra.get('warning_count', 0))} Warn</div></div>
    <div class="kpi"><div class="lbl">Unicode Hygiene</div><div class="val">{e(hyg_val)}</div></div>
    <div class="kpi"><div class="lbl">License Tier</div><div class="val">{e(str(lic.get('tier') or 'OPEN_SOURCE_CORE'))}</div></div>
  </section>
  <section class='card'>
    <h2>Holistic 8-Axis Resilience Radar &amp; Rebalance Directives</h2>
    <div class='radar-grid'>
      <div>{radar_svg}</div>
      <div>
        <p style='margin-top:0'><span class='pill {h_cls}'>{e(h_verdict)}</span> &nbsp; Harmonic Index: <b>{h_idx:.1f}</b> &bull; Skew Spread: <b>{h_spread:.1f}</b></p>
        <p style='margin:6px 0;font-size:13px;color:var(--muted)'>H1 2027 Urgency Buckets: <b>{b0}</b> Immediate Critical &bull; <b>{b1}</b> Pre-2027-H1 &bull; <b>{b2}</b> Multi-Basis Orthogonal</p>
        <ul class='dir-list'>{dir_items}</ul>
      </div>
    </div>
  </section>
  {probe_rows}
  <section class='card'><h2>Detected Cryptographic Families</h2><table><thead><tr><th>Family</th><th>Detected</th><th>Algorithms</th></tr></thead><tbody>{''.join(fam_rows)}</tbody></table></section>
  {infra_section}
  {ratchet_html}
  <section class='card'><h2>Prioritized Migration Roadmap</h2><ul>{steps_li}</ul></section>
  <footer class='footer'>Generated 100% offline with zero external dependencies by KPF-432 v{e(VERSION)} &bull; Full Report Seal (SHAKE256): <code>{e(canonical_digest)}</code></footer>
</div></body></html>
"""


# =============================================================================
# BUILT-IN STDLIB MCP SERVER (JSON-RPC 2.0 OVER STDIO FOR ANY AI AGENT)
# =============================================================================

_MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "kpf432_audit_repo",
        "description": "Audit a local repository for post-quantum diversity, 6-axis holistic resilience radar, X.509/TLS/SSH/WireGuard/Docker perimeter risks, Unicode BiDi hygiene (CVE-2021-42574), CycloneDX 1.6 CBOM, and SARIF 2.1.0.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory path to audit"},
                "mode": {"type": "string", "enum": ["observe", "hybrid", "enforce", "ai-accelerated-2027"], "default": "observe"},
                "allow_cjk": {"type": "boolean", "default": False},
                "include_cbom": {"type": "boolean", "default": False},
                "include_sarif": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "kpf432_probe_tls",
        "description": "Probe a live TLS endpoint (host[:port]) and return TLS version, cipher, pure-Python ASN.1 DER X.509 RSA/ECC/PQC bit-length details, certificate expiry, and CDN vs self-hosted attribution.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Hostname or host:port (e.g. github.com or example.com:443)"},
                "timeout": {"type": "number", "default": 8.0},
            },
            "required": ["target"],
        },
    },
    {
        "name": "kpf432_check_hygiene",
        "description": "Inspect code or patch text for CVE-2021-42574 BiDi override controls, invisible zero-width characters, and unexpected CJK UI tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Source code or patch text to inspect"},
                "filename": {"type": "string", "default": "snippet.py"},
                "allow_cjk": {"type": "boolean", "default": False},
            },
            "required": ["text"],
        },
    },
    {
        "name": "kpf432_check_ratchet",
        "description": "Evaluate repository changes against a saved KPF-432 baseline snapshot JSON and detect any new cryptographic or perimeter regressions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory path to audit"},
                "baseline_path": {"type": "string", "description": "Path to saved baseline JSON snapshot"},
                "mode": {"type": "string", "enum": ["observe", "hybrid", "enforce", "ai-accelerated-2027"], "default": "hybrid"},
            },
            "required": ["path", "baseline_path"],
        },
    },
    {
        "name": "kpf432_rebalance_plan",
        "description": "Compute the 8-axis Holistic Resilience Radar (weak-link harmonic index, H1 2027 urgency buckets, provenance/license integrity, claim hygiene, and strictly defensive rebalance directives) to guide AI coding agents toward balanced hardening.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory path to evaluate"},
                "mode": {"type": "string", "enum": ["observe", "hybrid", "enforce", "ai-accelerated-2027"], "default": "ai-accelerated-2027"},
                "baseline_path": {"type": "string", "description": "Optional path to saved baseline JSON snapshot"},
                "allow_cjk": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "kpf432_verify_claim_hygiene",
        "description": "Audit a security news item, vendor claim, or technical article for Signal vs Unverified Hype (checks NIST FIPS, RFCs, CVE IDs, concrete crypto parameters, reproducible commands, scope caveats, boundary invariants, and sensationalist FUD flags).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "News article, announcement, or technical claim text to inspect"},
                "source_label": {"type": "string", "default": "mcp-input"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "kpf432_audit_web3_pqc",
        "description": "Audit a Web3/blockchain/DeFi repository for classical secp256k1/ed25519 and pairing ZK curve (BN254/BLS12-381/Sapling) exposure vs dual-basis ML-DSA-65 + SLH-DSA/Bonsai + X25519MLKEM1024 PQC readiness.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory path of Web3/blockchain/crypto codebase"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "kpf432_diff_probes",
        "description": "Compare two longitudinal TLS probe snapshots (T0 vs T1) with CUORE low-noise drift precision to detect silent TLS downgrades, expiry drops <= 14d, Chrome Mar 2027 P-256 regressions, or positive PQC upgrades.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prev_probes": {"type": "array", "description": "Baseline T0 list of probe result objects"},
                "curr_probes": {"type": "array", "description": "Current T1 list of probe result objects"},
            },
            "required": ["prev_probes", "curr_probes"],
        },
    },
]


def _mcp_dispatch_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name == "kpf432_audit_repo":
        target = str(arguments.get("path") or "").strip()
        if not target:
            raise ValueError("Missing required 'path'")
        rep = audit_directory_diversity(target, allow_cjk=bool(arguments.get("allow_cjk", False)))
        rep["migration"] = evaluate_migration_policy(rep, mode=str(arguments.get("mode") or "observe"))
        rep["holistic_radar"] = evaluate_holistic_resilience_radar(rep)
        if arguments.get("include_cbom"):
            rep["cbom"] = format_cyclonedx_cbom(rep)
        if arguments.get("include_sarif"):
            rep["sarif"] = format_sarif_report(rep)
        return rep
    if name == "kpf432_probe_tls":
        target = str(arguments.get("target") or "").strip()
        if not target:
            raise ValueError("Missing required 'target'")
        return probe_tls_endpoint(target, timeout=float(arguments.get("timeout", 8.0)))
    if name == "kpf432_check_hygiene":
        txt = str(arguments.get("text") or "")
        fname = str(arguments.get("filename") or "snippet.py")
        findings = scan_text_unicode_hygiene(txt, fname, "code", allow_cjk=bool(arguments.get("allow_cjk", False)))
        return {"clean": len(findings) == 0, "findings_count": len(findings), "findings": findings}
    if name == "kpf432_check_ratchet":
        target = str(arguments.get("path") or "").strip()
        b_path = str(arguments.get("baseline_path") or "").strip()
        if not target or not b_path:
            raise ValueError("Missing required 'path' or 'baseline_path'")
        rep = audit_directory_diversity(target)
        base_doc = json.loads(Path(b_path).read_text(encoding="utf-8"))
        ratchet_res = evaluate_ratchet_baseline(rep, base_doc)
        rep["ratchet"] = ratchet_res
        rep["migration"] = evaluate_migration_policy(rep, mode=str(arguments.get("mode") or "hybrid"), ratchet=ratchet_res)
        rep["holistic_radar"] = evaluate_holistic_resilience_radar(rep, ratchet=ratchet_res)
        return rep
    if name == "kpf432_rebalance_plan":
        target = str(arguments.get("path") or "").strip()
        if not target:
            raise ValueError("Missing required 'path'")
        mode = str(arguments.get("mode") or "ai-accelerated-2027")
        rep = audit_directory_diversity(target, allow_cjk=bool(arguments.get("allow_cjk", False)))
        ratchet_res: Optional[Dict[str, Any]] = None
        b_path = str(arguments.get("baseline_path") or "").strip()
        if b_path:
            base_doc = json.loads(Path(b_path).read_text(encoding="utf-8"))
            ratchet_res = evaluate_ratchet_baseline(rep, base_doc)
            rep["ratchet"] = ratchet_res
        rep["migration"] = evaluate_migration_policy(rep, mode=mode, ratchet=ratchet_res)
        holistic = evaluate_holistic_resilience_radar(rep, ratchet=ratchet_res)
        rep["holistic_radar"] = holistic
        return {
            "version": VERSION,
            "target": target,
            "policy_mode": rep["migration"]["policy_mode"],
            "diversity_score": rep["diversity_score"],
            "posture": rep["posture"],
            "migration": rep["migration"],
            "holistic_radar": holistic,
            "weakest_axes": holistic["weakest_axes"],
            "h1_2027_urgency_buckets": holistic["h1_2027_urgency_buckets"],
            "rebalance_directives": holistic["rebalance_directives"],
            "defensive_guardrail": "DEFENSIVE_HARDENING_ONLY",
        }
    if name == "kpf432_verify_claim_hygiene":
        txt = str(arguments.get("text") or "")
        lbl = str(arguments.get("source_label") or "mcp-input")
        return evaluate_claim_and_news_hygiene(txt, source_label=lbl)
    if name == "kpf432_audit_web3_pqc":
        target = str(arguments.get("path") or "").strip()
        if not target:
            raise ValueError("Missing required 'path'")
        return audit_web3_pqc_surface(target)
    if name == "kpf432_diff_probes":
        p0 = arguments.get("prev_probes") or []
        p1 = arguments.get("curr_probes") or []
        return compare_probe_snapshots(p0, p1)
    raise KeyError(f"Unknown MCP tool: {name}")


def handle_mcp_jsonrpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Process one MCP JSON-RPC 2.0 request/notification and return response dict (or None)."""
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    method = str(msg.get("method") or "")
    msg_id = msg.get("id")
    is_notif = ("id" not in msg) or (msg_id is None and method.startswith("notifications/"))
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        req_proto = str(params.get("protocolVersion") or "2024-11-05")
        proto = req_proto if req_proto.startswith("202") else "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "kpf432-shield", "version": VERSION},
            },
        }
    if method == "notifications/initialized" or is_notif:
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": _MCP_TOOLS}}
    if method == "tools/call":
        t_name = str(params.get("name") or "")
        t_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not t_name:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Missing tool name"}}
        try:
            res = _mcp_dispatch_tool(t_name, t_args)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    "structuredContent": res,
                    "isError": False,
                },
            }
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": str(exc)}}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


_MCP_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024


def run_mcp_stdio_server() -> int:
    """Run stdlib JSON-RPC 2.0 MCP server over stdin/stdout (supports ndjson and Content-Length framing)."""
    inp = sys.stdin.buffer
    out = sys.stdout.buffer
    while True:
        line = inp.readline()
        if not line:
            break
        stripped = line.strip()
        if not stripped:
            continue
        framed = False
        payload_bytes: Optional[bytes] = None
        pre_error: Optional[Dict[str, Any]] = None
        if stripped.lower().startswith(b"content-length:"):
            framed = True
            raw_len = stripped.split(b":", 1)[1].strip()
            while True:
                hdr_line = inp.readline()
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            try:
                length = int(raw_len)
            except ValueError:
                length = -1
            if length <= 0 or length > _MCP_MAX_PAYLOAD_BYTES:
                pre_error = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: invalid or oversized Content-Length"},
                }
            else:
                payload_bytes = inp.read(length)
        elif len(stripped) > _MCP_MAX_PAYLOAD_BYTES:
            pre_error = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: payload exceeds 4 MiB cap"},
            }
        else:
            payload_bytes = stripped

        if pre_error is not None:
            resp = pre_error
        else:
            try:
                msg = json.loads((payload_bytes or b"").decode("utf-8"))
            except Exception as exc:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            else:
                resp = handle_mcp_jsonrpc_message(msg)

        if resp is not None:
            raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            if framed:
                out.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
            else:
                out.write(raw + b"\n")
            out.flush()
    return 0


def _der_tlv(tag: int, val: bytes) -> bytes:
    n = len(val)
    if n < 0x80:
        lb = bytes([n])
    elif n < 0x100:
        lb = bytes([0x81, n])
    else:
        lb = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + lb + val


def _der_oid_bytes(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks: List[int] = []
        v = arc
        while v:
            chunks.append(v & 0x7F)
            v >>= 7
        for i in range(len(chunks) - 1, -1, -1):
            b = chunks[i] | (0x80 if i > 0 else 0)
            out.append(b)
    return bytes(out)


def _build_selftest_pem_cert(sig_oid: str, spki_oid: str, rsa_bits: int = 0) -> str:
    alg_sig = _der_tlv(0x30, _der_tlv(0x06, _der_oid_bytes(sig_oid)))
    if rsa_bits > 0:
        mod_bytes = bytearray([0x80 | 0x01]) + bytearray(rsa_bits // 8 - 1)
        mod_int = _der_tlv(0x02, b"\x00" + bytes(mod_bytes))
        exp_int = _der_tlv(0x02, b"\x01\x00\x01")
        rsa_pub_seq = _der_tlv(0x30, mod_int + exp_int)
        spki = _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x06, _der_oid_bytes(spki_oid))) + _der_tlv(0x03, b"\x00" + rsa_pub_seq))
    else:
        spki = _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x06, _der_oid_bytes(spki_oid))) + _der_tlv(0x03, b"\x00\x01\x02\x03"))
    tbs = _der_tlv(0x30, spki)
    cert_der = _der_tlv(0x30, tbs + alg_sig + _der_tlv(0x03, b"\x00\xaa"))
    b64 = base64.encodebytes(cert_der).decode("ascii").strip()
    return f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n"


def run_self_test() -> Dict[str, Any]:
    import tempfile

    shake_kat_ok = (
        shake256_hex(b"", 32)
        == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    )

    kp = hybrid_keygen(b"kpf432-v120-standalone-self-test")
    msg1 = b"CIRG Algorithm Diversity: Module-LWE (k=4,l=4) AND Stateful WOTS+/Merkle (H=6)"
    msg2 = b"Second message uses strictly monotonic leaf_idx=1"

    sig1 = hybrid_sign(kp["secret_key"], msg1)
    sig2 = hybrid_sign(kp["secret_key"], msg2)
    leaf0 = sig1["wots_merkle_sig"]["leaf_idx"]
    leaf1 = sig2["wots_merkle_sig"]["leaf_idx"]
    monotonic_ok = (leaf0 == 0 and leaf1 == 1 and kp["secret_key"]["wots_merkle"]["next_leaf_idx"] == 2)

    ver_ok = hybrid_verify(kp["public_key"], msg1, sig1)
    ver2_ok = hybrid_verify(kp["public_key"], msg2, sig2)

    # Exhaustion check
    exhaust_sk = json.loads(json.dumps(kp["secret_key"]))
    exhaust_sk["wots_merkle"]["next_leaf_idx"] = MERKLE_LEAVES
    exhaust_raised = False
    try:
        hybrid_sign(exhaust_sk, msg1)
    except RuntimeError as exc:
        exhaust_raised = "STATEFUL_WOTS_LEAVES_EXHAUSTED" in str(exc)

    # Independent tamper rejection on both roots
    bad_lattice = json.loads(json.dumps(sig1))
    bad_lattice["mlwe_sig"]["c_seed_hex"] = ("0" if bad_lattice["mlwe_sig"]["c_seed_hex"][0] != "0" else "1") + bad_lattice["mlwe_sig"]["c_seed_hex"][1:]
    ver_bad_lattice = hybrid_verify(kp["public_key"], msg1, bad_lattice)

    bad_wots = json.loads(json.dumps(sig1))
    bad_wots["wots_merkle_sig"]["r_hex"] = ("0" if bad_wots["wots_merkle_sig"]["r_hex"][0] != "0" else "1") + bad_wots["wots_merkle_sig"]["r_hex"][1:]
    ver_bad_wots = hybrid_verify(kp["public_key"], msg1, bad_wots)

    # Unicode BiDi hygiene + Infra perimeter (DER X.509, OpenSSH, TLS/SSH) + SARIF + CBOM + Ratchet
    with tempfile.TemporaryDirectory() as tmpd:
        tp = Path(tmpd)
        (tp / "sample.py").write_text(
            "# Uses ML-KEM-768 and \u202eBiDi\u200bSample\n"
            "# stray token: \u6536\u8d77\n",
            encoding="utf-8",
        )
        (tp / "rsa_server.pem").write_text(
            _build_selftest_pem_cert("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", rsa_bits=2048),
            encoding="utf-8",
        )
        (tp / "mldsa.pem").write_text(
            _build_selftest_pem_cert("2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18"),
            encoding="utf-8",
        )
        ssh_kt = b"ssh-rsa"
        ssh_e = b"\x01\x00\x01"
        ssh_n = b"\x00\x81" + (b"\x00" * 255)
        ssh_wire = struct.pack(">I", len(ssh_kt)) + ssh_kt + struct.pack(">I", len(ssh_e)) + ssh_e + struct.pack(">I", len(ssh_n)) + ssh_n
        (tp / "authorized_keys").write_text(f"ssh-rsa {base64.b64encode(ssh_wire).decode('ascii')} ops@box\n", encoding="utf-8")
        (tp / "nginx.conf").write_text("ssl_protocols TLSv1.1 TLSv1.2;\nssl_ecdh_curve X25519;\n", encoding="utf-8")
        (tp / "sshd_config").write_text("KexAlgorithms mlkem768x25519-sha256\n", encoding="utf-8")
        (tp / "wg0.conf").write_text("[Interface]\nPrivateKey = AAAA\n[Peer]\nPublicKey = BBBB\n", encoding="utf-8")

        rep = audit_directory_diversity(tp)
        baseline = build_baseline_snapshot(rep)
        rat_unchanged = evaluate_ratchet_baseline(rep, baseline)

        # Simulate regression: new Dockerfile keygen line
        (tp / "Dockerfile").write_text("FROM alpine\nRUN apk add openssl=3.0.12\nRUN openssl genrsa -out /tmp/k.pem 2048\n", encoding="utf-8")
        rep2 = audit_directory_diversity(tp)
        rat_regressed = evaluate_ratchet_baseline(rep2, baseline)
        rep2["ratchet"] = rat_regressed
        mig_hybrid = evaluate_migration_policy(rep, mode="hybrid", ratchet=rat_unchanged)
        mig_enforce = evaluate_migration_policy(rep2, mode="enforce", ratchet=rat_regressed)

        # Offline TLS probe analyzer + Executive HTML/PDF + MCP JSON-RPC 2.0 self-checks
        probe_sim = _analyze_tls_probe_result(
            "api.example.com", 443,
            tls_version="TLSv1.3",
            cipher_tuple=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            der_cert=base64.b64decode(_build_selftest_pem_cert("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", rsa_bits=2048).split("\n", 1)[1].rsplit("\n-----END", 1)[0]),
            peer_cert_dict={"notAfter": "Dec 31 23:59:59 2030 GMT", "issuer": ((("organizationName", "Let's Encrypt"),),)},
            headers_map={"server": "nginx"},
            cert_verified=True,
        )
        rep2["tls_probes"] = [probe_sim]
        rep2["migration"] = mig_enforce
        rep2["holistic_radar"] = evaluate_holistic_resilience_radar(rep2, ratchet=rat_regressed)
        sarif = format_sarif_report(rep2)
        cbom = format_cyclonedx_cbom(rep2)
        exec_html = render_executive_html_report(rep2, validate_license_key("KPF432-TEAM-VERIFIED0001"))

        mcp_init = handle_mcp_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        mcp_tools = handle_mcp_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        mcp_hyg = handle_mcp_jsonrpc_message({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "kpf432_check_hygiene", "arguments": {"text": "ok \u202eBiDi", "filename": "x.py"}},
        })
        mcp_reb = handle_mcp_jsonrpc_message({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "kpf432_rebalance_plan", "arguments": {"path": str(tp), "mode": "ai-accelerated-2027"}},
        })
        mcp_claim = handle_mcp_jsonrpc_message({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "kpf432_verify_claim_hygiene", "arguments": {"text": "NIST FIPS 203 ML-KEM and X25519MLKEM768 with --probe host:443 (caveat: passive handshake only).", "source_label": "self-test"}},
        })
        w3_dir = tp / "web3_test"
        w3_dir.mkdir()
        (w3_dir / "signer.rs").write_text("use k256::ecdsa; use sapling::Spend; type Curve = BN254;\n", encoding="utf-8")
        (w3_dir / "pqc_ready.rs").write_text("use ml_dsa_65::Keypair; use slh_dsa_sha2_128s::Sig; const KEM: &str = \"X25519MLKEM1024\"; type Proof = Plonky3;\n", encoding="utf-8")
        w3_res = audit_web3_pqc_surface(w3_dir)
        mcp_w3 = handle_mcp_jsonrpc_message({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "kpf432_audit_web3_pqc", "arguments": {"path": str(w3_dir)}},
        })
        drift_res = compare_probe_snapshots(
            [{"target": "node.example:443", "tls_version": "TLSv1.3", "chrome_mar2027_p256_exposed": False, "cert_days_remaining": 60}],
            [{"target": "node.example:443", "tls_version": "TLSv1.2", "chrome_mar2027_p256_exposed": True, "cert_days_remaining": 2}],
        )
        mcp_drift = handle_mcp_jsonrpc_message({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {
                "name": "kpf432_diff_probes",
                "arguments": {
                    "prev_probes": [{"target": "a:443", "tls_version": "TLSv1.2", "chrome_mar2027_p256_exposed": True}],
                    "curr_probes": [{"target": "a:443", "tls_version": "TLSv1.3", "chrome_mar2027_p256_exposed": False}],
                },
            },
        })
        web3_pqc_ok = (
            w3_res["summary_counts"]["classical_signers"] >= 1
            and w3_res["summary_counts"]["pairing_zk_curves"] >= 1
            and w3_res["summary_counts"]["lattice_pqc_signatures"] >= 1
            and w3_res["summary_counts"]["hybrid_p2p_kem"] >= 1
            and isinstance(mcp_w3, dict)
        )
        cuore_drift_ok = (
            drift_res["regressions_count"] == 3
            and drift_res["drift_snr_status"] == "SILENT_REGRESSION_DETECTED"
            and mcp_drift["result"]["structuredContent"]["drift_snr_status"] == "POSITIVE_PQC_EVOLUTION"
        )
        mig_2027 = evaluate_migration_policy(rep, mode="ai-accelerated-2027", ratchet=rat_unchanged)
        hol_radar = rep2["holistic_radar"]
        radar_svg_check = render_holistic_radar_svg(hol_radar)

        prov_dir = tp / "prov_test"
        prov_dir.mkdir()
        (prov_dir / "LICENSE.md").write_text("Dual-License: Commercial CI/CD requires paid license.\nAuthor: Test\n", encoding="utf-8")
        (prov_dir / "pyproject.toml").write_text('license = {text = "Apache-2.0"}\n', encoding="utf-8")
        prov_res = audit_provenance_and_license_integrity(prov_dir)
        claim_hype = evaluate_claim_and_news_hygiene("100% unhackable! Experts say quantum apocalypse breaks all encryption overnight!")
        claim_sig = evaluate_claim_and_news_hygiene("NIST FIPS 203/204 ML-KEM and ML-DSA with WireGuard PresharedKey caveat: reference implementation.")
        provenance_and_claim_ok = (
            prov_res["license_mismatch_detected"] is True
            and any(f["rule_id"] == "KPF-PROV-LICENSE-MISMATCH" for f in prov_res["findings"])
            and claim_hype["verdict"] == "SENSATIONAL_OR_UNVERIFIED_HYPE"
            and claim_sig["verdict"] == "VERIFIABLE_ENGINEERING_SIGNAL"
        )

        hyg_cats = {f["category"] for f in rep["hygiene"]["findings"]}
        hygiene_ok = (
            not rep["hygiene"]["clean"]
            and "BIDI_OVERRIDE" in hyg_cats
            and "ZERO_WIDTH" in hyg_cats
            and "STRAY_CJK_UI_TOKEN" in hyg_cats
        )
        infra_rules = {f["rule_id"] for f in rep["infrastructure"]["findings"]}
        infra2_rules = {f["rule_id"] for f in rep2["infrastructure"]["findings"]}
        infra_details = {f.get("detail") for f in rep["infrastructure"]["findings"]}
        infra_perimeter_ok = (
            "KPF-INFRA-X509-RSA" in infra_rules
            and "RSA-2048" in infra_details
            and "KPF-INFRA-X509-PQC-READY" in infra_rules
            and "KPF-INFRA-SSH-RSA-KEY" in infra_rules
            and "ssh-rsa-2048" in infra_details
            and "KPF-INFRA-TLS-LEGACY-PROTOCOL" in infra_rules
            and "KPF-INFRA-SSH-HYBRID-KEX" in infra_rules
            and "KPF-INFRA-WIREGUARD-NO-PSK" in infra_rules
            and "KPF-INFRA-OPENSSL-PRE-35" in infra2_rules
            and rep["infrastructure"]["hybrid_pqc_kex_detected"] is True
            and rep["infrastructure"]["pqc_certificates_detected"] is True
        )
        tls_probe_analyzer_ok = (
            probe_sim["connected"] is True
            and probe_sim["cert_detail"] == "RSA-2048"
            and probe_sim["is_managed_cdn"] is False
            and probe_sim["risk_level"] == "MODERATE"
        )
        html_report_ok = (
            exec_html.startswith("<!DOCTYPE html>")
            and "@media print" in exec_html
            and "api.example.com:443" in exec_html
            and "SHAKE256" in exec_html
            and "kpf432-holistic-radar-svg" in exec_html
        )
        mcp_server_ok = (
            isinstance(mcp_init, dict) and mcp_init["result"]["serverInfo"]["version"] == VERSION
            and isinstance(mcp_tools, dict) and len(mcp_tools["result"]["tools"]) == 8
            and isinstance(mcp_hyg, dict) and not mcp_hyg["result"]["structuredContent"]["clean"]
            and isinstance(mcp_reb, dict) and len(mcp_reb["result"]["structuredContent"]["rebalance_directives"]) >= 1
            and isinstance(mcp_claim, dict) and mcp_claim["result"]["structuredContent"]["verdict"] == "VERIFIABLE_ENGINEERING_SIGNAL"
        )
        holistic_radar_ok = (
            len(hol_radar.get("axes") or {}) == 8
            and isinstance(hol_radar.get("harmonic_resilience_index"), float)
            and "<svg" in radar_svg_check
            and "kpf432-holistic-radar-svg" in radar_svg_check
            and mig_2027.get("deadline_target") == "2027-H1"
        )
        ratchet_baseline_ok = (
            rat_unchanged["ratchet_passed"] is True
            and rat_unchanged["new_findings_count"] == 0
            and rat_regressed["ratchet_passed"] is False
            and rat_regressed["new_findings_count"] >= 1
            and any(r.get("baselineState") == "new" for r in sarif["runs"][0]["results"])
        )
        tiered_policy_ok = (
            mig_hybrid["policy_passed"] is True
            and mig_hybrid["ratchet_waiver_applied"] is True
            and mig_enforce["policy_passed"] is False
        )
        sarif_ok = sarif.get("version") == "2.1.0" and len(sarif["runs"][0]["results"]) >= 5
        cbom_ok = (
            cbom.get("bomFormat") == "CycloneDX"
            and cbom.get("specVersion") == "1.6"
            and any((c.get("cryptoProperties") or {}).get("assetType") == "certificate" for c in cbom["components"])
            and any((c.get("bom-ref") or "").startswith("tls-probe:") for c in cbom["components"])
        )

    lic_free = validate_license_key("")
    lic_team = validate_license_key("KPF432-TEAM-VERIFIED0001")
    lic_ent = validate_license_key("KPF432-ENT-VERIFIED0001")
    badge_svg = render_cirg_badge_svg(100.0, "POLYPHONIC_MULTI_BASIS_READY")
    cert_md = format_compliance_certificate_md(
        {
            "target": "self-test",
            "diversity_score": 100.0,
            "posture": "POLYPHONIC_MULTI_BASIS_READY",
            "families": {},
            "hygiene": {"clean": True, "error_count": 0, "warning_count": 0},
            "migration": {"current_tier": "TIER_3_MULTI_BASIS_READY", "policy_mode": "enforce", "policy_passed": True},
        },
        lic_team,
    )
    cz_cert_md = format_compliance_certificate_md(
        {
            "target": "self-test-cz",
            "diversity_score": 100.0,
            "posture": "POLYPHONIC_MULTI_BASIS_READY",
            "families": {},
            "hygiene": {"clean": True, "error_count": 0, "warning_count": 0},
            "migration": {"current_tier": "TIER_3_MULTI_BASIS_READY", "policy_mode": "enforce", "policy_passed": True},
        },
        lic_team,
        profile="cz-nukib",
        lang="cs",
    )

    bad_bool_leaf = json.loads(json.dumps(sig1))
    bad_bool_leaf["wots_merkle_sig"]["leaf_idx"] = True
    bad_suite = json.loads(json.dumps(sig1))
    bad_suite["suite_id"] = "WRONG-SUITE"
    bad_upper_hex = json.loads(json.dumps(sig1))
    bad_upper_hex["mlwe_sig"]["c_seed_hex"] = bad_upper_hex["mlwe_sig"]["c_seed_hex"].upper()
    neg_off_rejected = False
    try:
        _parse_der_tlv(b"\x30\x00", -1)
    except ValueError:
        neg_off_rejected = True
    defensive_hardening_ok = (
        _decode_der_oid(bytes([0x81] * 5000 + [0x01])) == ""
        and neg_off_rejected
        and hybrid_verify(kp["public_key"], msg1, bad_bool_leaf)["valid"] is False
        and hybrid_verify(kp["public_key"], msg1, bad_suite)["valid"] is False
        and hybrid_verify(kp["public_key"], msg1, bad_upper_hex)["valid"] is False
    )

    p256_pem = _build_selftest_pem_cert("1.2.840.10045.2.1", "1.2.840.10045.3.1.7")
    p384_pem = _build_selftest_pem_cert("1.2.840.10045.2.1", "1.3.132.0.34")
    p256_findings = inspect_pem_certificates(p256_pem, "ca_p256.pem")
    p384_findings = inspect_pem_certificates(p384_pem, "ca_p384.pem")
    rsa_leaf_der = base64.b64decode(_build_selftest_pem_cert("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", rsa_bits=2048).split("\n", 1)[1].rsplit("\n-----END", 1)[0])
    p256_ca_der = base64.b64decode(p256_pem.split("\n", 1)[1].rsplit("\n-----END", 1)[0])
    p384_ca_der = base64.b64decode(p384_pem.split("\n", 1)[1].rsplit("\n-----END", 1)[0])
    probe_ca_p256 = _analyze_tls_probe_result(
        "p256-ca.example.com", 443,
        tls_version="TLSv1.3",
        cipher_tuple=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        der_cert=rsa_leaf_der,
        peer_cert_dict={"notAfter": "Dec 31 23:59:59 2030 GMT", "issuer": ((("organizationName", "Demo CA"),),)},
        headers_map={},
        cert_verified=True,
        chain_ders=[rsa_leaf_der, p256_ca_der],
    )
    probe_leaf_p256_p384_ca = _analyze_tls_probe_result(
        "adyen-pattern.example.com", 443,
        tls_version="TLSv1.3",
        cipher_tuple=("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128),
        der_cert=p256_ca_der,
        peer_cert_dict={"notAfter": "Dec 31 23:59:59 2030 GMT", "issuer": ((("organizationName", "Demo CA"),),)},
        headers_map={},
        cert_verified=True,
        chain_ders=[p256_ca_der, p384_ca_der],
        pqc_kex_info={"probed": True, "hrr": True, "group_hex": "0x11ec", "pqc_kex_group": "X25519MLKEM768", "hybrid_pqc_kex_negotiated": True},
    )
    hrr_ext = struct.pack("!HHH", 0x0033, 2, 0x11EC)
    hrr_body = struct.pack("!H", 0x0303) + bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c") + b"\x00\x13\x02\x00" + struct.pack("!H", len(hrr_ext)) + hrr_ext
    hrr_pkt = struct.pack("!BHH", 22, 0x0303, 4 + len(hrr_body)) + b"\x02" + len(hrr_body).to_bytes(3, "big") + hrr_body
    wire_pqc_kex_ok = _parse_tls13_server_hello_group(hrr_pkt)
    ecdsa_p256_mar2027_ok = (
        any(f["rule_id"] == "KPF-INFRA-X509-ECDSA-P256-MAR2027" and f["severity"] == "error" for f in p256_findings)
        and any(f["rule_id"] == "KPF-INFRA-X509-CLASSICAL-ECC" and f["severity"] == "warning" for f in p384_findings)
        and not any(f["rule_id"] == "KPF-INFRA-X509-ECDSA-P256-MAR2027" for f in p384_findings)
        and probe_ca_p256["chrome_mar2027_p256_exposed"] is True
        and probe_ca_p256["chain_p256_ca_detected"] is True
        and probe_ca_p256["risk_level"] == "CRITICAL"
        and any(f["rule_id"] == "KPF-PROBE-CA-ECDSA-P256-MAR2027" for f in probe_ca_p256["findings"])
        and probe_leaf_p256_p384_ca["leaf_p256_detected"] is True
        and probe_leaf_p256_p384_ca["chain_p256_ca_detected"] is False
        and probe_leaf_p256_p384_ca["chrome_mar2027_p256_exposed"] is False
        and probe_leaf_p256_p384_ca["hybrid_pqc_kex_negotiated"] is True
        and probe_leaf_p256_p384_ca["risk_level"] == "LOW"
        and wire_pqc_kex_ok["hybrid_pqc_kex_negotiated"] is True
        and wire_pqc_kex_ok["pqc_kex_group"] == "X25519MLKEM768"
    )

    bad_lean = "-- sorry native_decide comment ignored\ntheorem t : True := by sorry\naxiom bad_ax : False\ndef f := native_decide\n"
    clean_lean = "-- theorem verified cleanly\ntheorem ok_t : True := trivial\n"
    bad_pf = scan_formal_proof_hygiene(bad_lean, "bad.lean")
    clean_pf = scan_formal_proof_hygiene(clean_lean, "clean.lean")
    bad_pf_rules = {x["rule_id"] for x in bad_pf}
    formal_proof_hygiene_ok = (
        {"KPF-PROOF-UNPROVEN-HOLE", "KPF-PROOF-CUSTOM-AXIOM", "KPF-PROOF-KERNEL-BYPASS"} <= bad_pf_rules
        and len(clean_pf) == 0
    )

    passed = (
        shake_kat_ok
        and ver_ok["valid"] is True
        and ver2_ok["valid"] is True
        and monotonic_ok
        and exhaust_raised
        and ver_bad_lattice["valid"] is False
        and ver_bad_lattice["mlwe_valid"] is False
        and ver_bad_lattice["wots_merkle_valid"] is True
        and ver_bad_wots["valid"] is False
        and ver_bad_wots["wots_merkle_valid"] is False
        and ver_bad_wots["mlwe_valid"] is True
        and defensive_hardening_ok
        and ecdsa_p256_mar2027_ok
        and formal_proof_hygiene_ok
        and hygiene_ok
        and infra_perimeter_ok
        and tls_probe_analyzer_ok
        and html_report_ok
        and mcp_server_ok
        and holistic_radar_ok
        and provenance_and_claim_ok
        and ratchet_baseline_ok
        and tiered_policy_ok
        and sarif_ok
        and cbom_ok
        and web3_pqc_ok
        and cuore_drift_ok
        and lic_free["tier"] == "OPEN_SOURCE_CORE"
        and lic_team["tier"] == "TEAM_COMMERCIAL"
        and lic_ent["tier"] == "ENTERPRISE_SHIELD"
        and "<svg" in badge_svg
        and "KPF-432 CIRG" in badge_svg
        and "TEAM_COMMERCIAL" in cert_md
        and "NÚKIB" in cz_cert_md
        and "NIS2" in cz_cert_md
    )
    return {
        "self_test_passed": passed,
        "version": VERSION,
        "suite_id": SUITE_ID,
        "shake256_kat_ok": shake_kat_ok,
        "key_id": kp["public_key"]["key_id"],
        "monotonic_leaves": [leaf0, leaf1],
        "leaf_exhaustion_guarded": exhaust_raised,
        "valid_verification": ver_ok,
        "tamper_lattice_rejected": not ver_bad_lattice["valid"],
        "tamper_wots_rejected": not ver_bad_wots["valid"],
        "defensive_hardening_ok": defensive_hardening_ok,
        "ecdsa_p256_mar2027_ok": ecdsa_p256_mar2027_ok,
        "formal_proof_hygiene_ok": formal_proof_hygiene_ok,
        "hygiene_detector_ok": hygiene_ok,
        "infra_perimeter_ok": infra_perimeter_ok,
        "tls_probe_analyzer_ok": tls_probe_analyzer_ok,
        "html_report_ok": html_report_ok,
        "mcp_server_ok": mcp_server_ok,
        "holistic_radar_ok": holistic_radar_ok,
        "provenance_and_claim_ok": provenance_and_claim_ok,
        "ratchet_baseline_ok": ratchet_baseline_ok,
        "tiered_policy_ok": tiered_policy_ok,
        "sarif_v21_ok": sarif_ok,
        "cyclonedx_cbom_v16_ok": cbom_ok,
        "web3_pqc_ok": web3_pqc_ok,
        "cuore_drift_ok": cuore_drift_ok,
    }


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(path.name + ".tmp")
    tmp_path.write_text(text, encoding="utf-8")
    os.replace(tmp_path, path)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=f"KPF-432 PQC Shield & CIRG Auditor v{VERSION}")
    parser.add_argument("--self-test", action="store_true", help="Run SHAKE256 KAT, dual-root, stateful counter, hygiene, SARIF & CBOM self-test")
    parser.add_argument("--keygen", action="store_true", help="Generate hybrid Module-LWE (k=4,l=4) + Stateful WOTS+/Merkle (H=6) keypair JSON")
    parser.add_argument("--seed", default="", help="Optional deterministic seed string for keygen")
    parser.add_argument("--sign", default="", help="Path to artifact file to sign (atomically increments keypair next_leaf_idx)")
    parser.add_argument("--verify", default="", help="Path to artifact file to verify")
    parser.add_argument("--key", default="", help="Path to full keypair JSON (containing secret_key)")
    parser.add_argument("--pub", default="", help="Path to keypair or public_key JSON")
    parser.add_argument("--sig", default="", help="Path to signature JSON")
    parser.add_argument("--out", default="", help="Output JSON path")
    parser.add_argument("--audit", default="", help="Directory path to scan for CIRG algorithm diversity & Unicode hygiene")
    parser.add_argument("--sarif", default="", help="Optional SARIF 2.1.0 output path during --audit")
    parser.add_argument("--cbom", default="", help="Optional CycloneDX 1.6 CBOM JSON output path during --audit")
    parser.add_argument("--badge", default="", help="Optional output SVG badge path during --audit")
    parser.add_argument("--cert-md", default="", help="Optional output Markdown CIRG compliance certificate path during --audit")
    parser.add_argument("--profile", choices=("global", "eu-nis2", "cz-nukib"), default="global", help="Compliance mapping profile (global, eu-nis2, cz-nukib)")
    parser.add_argument("--lang", choices=("en", "cs"), default="en", help="Compliance certificate language (en or cs)")
    parser.add_argument("--allow-cjk", action="store_true", help="Allow CJK characters in repository text without stray-script warnings")
    parser.add_argument("--fail-on-hygiene", action="store_true", help="Exit with code 3 if Unicode/BiDi/stray-token hygiene findings exist")
    parser.add_argument("--license-key", default="", help="Optional Polar.sh / Creem.io commercial license key (or KPF432_LICENSE_KEY env)")
    parser.add_argument("--min-score", type=float, default=0.0, help="Fail with exit code 2 if diversity score is below threshold")
    parser.add_argument("--mode", choices=("observe", "hybrid", "enforce", "ai-accelerated-2027"), default="observe", help="Crypto-agility migration gate mode (observe|hybrid|enforce|ai-accelerated-2027)")
    parser.add_argument("--policy", choices=("", "observe", "hybrid", "enforce", "ai-accelerated-2027"), default="", help="Alias for --mode (supports ai-accelerated-2027 H1 2027 deadline)")
    parser.add_argument("--write-baseline", default="", help="Optional output JSON path for a progressive ratchet baseline snapshot")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON path to block new crypto/infra regressions (exit code 5)")
    parser.add_argument("--probe", action="append", default=[], help="Live TLS endpoint host[:port] to inspect (repeatable)")
    parser.add_argument("--probe-file", default="", help="Text file of live TLS endpoints (one host[:port] per line)")
    parser.add_argument("--probe-timeout", type=float, default=8.0, help="TLS probe timeout in seconds")
    parser.add_argument("--report-html", default="", help="Optional self-contained Executive HTML/PDF audit report output path")
    parser.add_argument("--audit-claim", default="", help="Evaluate a security news item, claim string, or .txt/.md file path for Signal vs Hype hygiene")
    parser.add_argument("--web3-audit", default="", help="Audit a Web3/blockchain/crypto codebase for classical signer/pairing curve exposure vs Sui/Zcash PQC readiness")
    parser.add_argument("--diff-probes", nargs=2, default=[], metavar=("PREV_JSON", "CURR_JSON"), help="Compare two longitudinal TLS probe JSON snapshots for silent downgrades, expiry drops, or PQC upgrades")
    parser.add_argument("--mcp", action="store_true", help="Run built-in stdlib MCP JSON-RPC 2.0 server over stdio")
    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio_server()

    if args.web3_audit:
        w3_report = audit_web3_pqc_surface(args.web3_audit)
        raw_w3 = json.dumps(w3_report, ensure_ascii=False, indent=2)
        if args.out:
            _atomic_write_text(Path(args.out), raw_w3)
        else:
            print(raw_w3)
        return 0 if w3_report["web3_posture"] != "WEB3_CLASSICAL_AND_PAIRING_EXPOSED" else 4

    if args.diff_probes:
        p0_doc = json.loads(Path(args.diff_probes[0]).read_text(encoding="utf-8"))
        p1_doc = json.loads(Path(args.diff_probes[1]).read_text(encoding="utf-8"))
        p0_list = p0_doc.get("tls_probes") if isinstance(p0_doc, dict) else p0_doc
        p1_list = p1_doc.get("tls_probes") if isinstance(p1_doc, dict) else p1_doc
        d_rep = compare_probe_snapshots(p0_list or [], p1_list or [])
        raw_d = json.dumps(d_rep, ensure_ascii=False, indent=2)
        if args.out:
            _atomic_write_text(Path(args.out), raw_d)
        else:
            print(raw_d)
        return 0 if d_rep["regressions_count"] == 0 else 5

    if args.audit_claim:
        claim_p = Path(args.audit_claim)
        if claim_p.exists() and claim_p.is_file():
            c_txt = claim_p.read_text(encoding="utf-8", errors="ignore")
            c_lbl = str(claim_p)
        else:
            c_txt = str(args.audit_claim)
            c_lbl = "cli-inline"
        c_res = evaluate_claim_and_news_hygiene(c_txt, source_label=c_lbl)
        raw_c = json.dumps(c_res, ensure_ascii=False, indent=2)
        if args.out:
            _atomic_write_text(Path(args.out), raw_c)
        else:
            print(raw_c)
        return 0 if c_res["verdict"] != "SENSATIONAL_OR_UNVERIFIED_HYPE" else 6

    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["self_test_passed"] else 1

    if args.keygen:
        seed_b = shake256_bytes(args.seed, 32) if args.seed else None
        kp = hybrid_keygen(seed_b)
        raw = json.dumps(kp, ensure_ascii=False, indent=2)
        if args.out:
            _atomic_write_text(Path(args.out), raw)
        else:
            print(raw)
        return 0

    if args.sign:
        if not args.key:
            parser.error("--sign requires --key <keypair.json>")
        key_path = Path(args.key)
        key_doc = json.loads(key_path.read_text(encoding="utf-8"))
        sk = key_doc["secret_key"] if "secret_key" in key_doc else key_doc
        data = Path(args.sign).read_bytes()
        sig = hybrid_sign(sk, data)
        try:
            _atomic_write_text(key_path, json.dumps(key_doc, ensure_ascii=False, indent=2))
        except OSError as exc:
            print(f"WARNING: failed to persist incremented next_leaf_idx to {key_path}: {exc}", file=sys.stderr)
        raw = json.dumps(sig, ensure_ascii=False, indent=2)
        if args.out:
            _atomic_write_text(Path(args.out), raw)
        else:
            print(raw)
        return 0

    if args.verify:
        if not args.pub or not args.sig:
            parser.error("--verify requires --pub <pub.json> and --sig <sig.json>")
        pub_doc = json.loads(Path(args.pub).read_text(encoding="utf-8"))
        pk = pub_doc["public_key"] if "public_key" in pub_doc else pub_doc
        sig_doc = json.loads(Path(args.sig).read_text(encoding="utf-8"))
        data = Path(args.verify).read_bytes()
        ver = hybrid_verify(pk, data, sig_doc)
        print(json.dumps(ver, ensure_ascii=False, indent=2))
        return 0 if ver.get("valid") else 2

    if args.audit or args.probe or args.probe_file:
        lic_val = str(args.license_key or os.environ.get("KPF432_LICENSE_KEY", "")).strip()
        lic_info = validate_license_key(lic_val)
        probe_results = _probe_targets_from_args(args.probe, args.probe_file, float(args.probe_timeout))

        effective_mode = args.policy or args.mode
        if args.audit:
            report = audit_directory_diversity(args.audit, allow_cjk=bool(args.allow_cjk))
            report["license"] = lic_info
            if probe_results:
                report["tls_probes"] = probe_results

            ratchet_res: Optional[Dict[str, Any]] = None
            if args.baseline:
                base_doc = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
                ratchet_res = evaluate_ratchet_baseline(report, base_doc)
                report["ratchet"] = ratchet_res

            report["migration"] = evaluate_migration_policy(report, mode=effective_mode, ratchet=ratchet_res)
            report["holistic_radar"] = evaluate_holistic_resilience_radar(report, ratchet=ratchet_res)

            if args.write_baseline:
                _atomic_write_text(
                    Path(args.write_baseline),
                    json.dumps(build_baseline_snapshot(report), ensure_ascii=False, indent=2),
                )
        else:
            report = {
                "auditor": f"KPF-432 Live TLS Perimeter Probe (v{VERSION})",
                "target": ", ".join(f"{p['host']}:{p['port']}" for p in probe_results) or "tls-probe",
                "scoring_basis": "live_tls_probes",
                "diversity_score": 100.0 if all(p.get("risk_level") == "LOW" for p in probe_results) else 50.0,
                "posture": "LIVE_TLS_PROBE",
                "families": {},
                "infrastructure": {
                    "infra_files_scanned": 0,
                    "findings_count": sum(len(p.get("findings") or []) for p in probe_results),
                    "critical_count": sum(1 for p in probe_results for f in (p.get("findings") or []) if f.get("severity") == "error"),
                    "warning_count": sum(1 for p in probe_results for f in (p.get("findings") or []) if f.get("severity") == "warning"),
                    "findings": [],
                },
                "hygiene": {"clean": True, "error_count": 0, "warning_count": 0, "findings": []},
                "migration": {"policy_mode": effective_mode, "current_tier": "LIVE_TLS_PROBE", "policy_passed": True, "recommended_steps": []},
                "license": lic_info,
                "tls_probes": probe_results,
            }
            ratchet_res = None
            report["holistic_radar"] = evaluate_holistic_resilience_radar(report, ratchet=None)
        if args.profile != "global":
            report["regulatory_profile"] = {
                "profile": args.profile,
                "lang": args.lang,
                "frameworks": ["EU NIS2 (2022/2555) Art. 21(2)(d),(h)", "CZ ZKB / NUKIB Crypto-Agility"],
                "zero_cloud_telemetry": True,
            }

        raw = json.dumps(report, ensure_ascii=False, indent=2)
        if args.out:
            _atomic_write_text(Path(args.out), raw)
        else:
            print(raw)
        if args.sarif:
            _atomic_write_text(Path(args.sarif), json.dumps(format_sarif_report(report), ensure_ascii=False, indent=2))
        if args.cbom:
            _atomic_write_text(Path(args.cbom), json.dumps(format_cyclonedx_cbom(report), ensure_ascii=False, indent=2))
        if args.badge and args.audit:
            _atomic_write_text(Path(args.badge), render_cirg_badge_svg(report["diversity_score"], report["posture"]))
        if args.cert_md:
            _atomic_write_text(Path(args.cert_md), format_compliance_certificate_md(report, lic_info, profile=args.profile, lang=args.lang))
        if args.report_html:
            _atomic_write_text(Path(args.report_html), render_executive_html_report(report, lic_info))

        if args.fail_on_hygiene and not report["hygiene"]["clean"]:
            return 3
        if ratchet_res is not None and not ratchet_res["ratchet_passed"]:
            return 5
        if not report["migration"]["policy_passed"]:
            return 4
        if args.audit and float(report["diversity_score"]) < float(args.min_score):
            return 2
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
