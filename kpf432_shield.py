#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KPF-432 Multi-Basis PQC Shield, Perimeter Auditor, CBOM/SARIF & Hygiene CLI (v1.2.0)
========================================================================================
100% pure Python 3.12 stdlib (0 external packages, 0 network calls, 0 tracking):
- Standard FIPS 202 SHAKE256 XOF & digest via Python stdlib hashlib.shake_256
- Root 1: Structured algebraic lattice Module-LWE / Module-SIS (q=8380417, n=256, k=4, l=4, NTT)
- Root 2: Stateful hash-tree WOTS+ (w=16, L=67) + Merkle tree (H=6, 64 one-time leaves)
- Strict Dual-Orthogonal Conjunction (requires BOTH independent roots to pass)
- Infrastructure Perimeter Scanner: pure-Python ASN.1 DER X.509 & OpenSSH wire parsers,
  TLS/Nginx/HAProxy/OpenSSL, sshd_config, Kubernetes cert-manager, Dockerfile keygen checks
- Tiered Crypto-Agility Policy Modes (`observe` -> `hybrid` -> `enforce`) & Ratchet Baseline
- CIRG Algorithm Diversity Auditor + CycloneDX 1.6 CBOM + SARIF 2.1.0 (`baselineState`) export
- Deterministic Unicode Hygiene Gate (CVE-2021-42574 BiDi overrides, zero-width, stray tokens)

Scope Notice:
  The bundled dual-root signer is a compact, zero-dependency reference/research implementation
  over SHAKE256 (not wire-compatible with NIST FIPS 204/205). Use audited NIST ML-DSA + SLH-DSA
  libraries for regulated production signing.

Author: Ihor Dietochevskyi (OMNISAVALON)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


VERSION = "1.2.0"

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
    a = (a_str or "").encode("utf-8")
    b = (b_str or "").encode("utf-8")
    diff = len(a) ^ len(b)
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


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
    try:
        rho = bytes.fromhex(str(pk["rho_hex"]))
        t_bytes = _b64u_decode(str(pk["t_b64"]))
        t = _unpack_vec(t_bytes, LATTICE_K)
        z1 = _unpack_vec(_b64u_decode(str(sig["z1_b64"])), LATTICE_L)
        z2 = _unpack_vec(_b64u_decode(str(sig["z2_b64"])), LATTICE_K)
        c_seed_hex = str(sig.get("c_seed_hex") or "")
        c_seed = bytes.fromhex(c_seed_hex)
        if len(c_seed) != 32:
            return {"valid": False, "reason": "INVALID_CHALLENGE_LENGTH"}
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
    try:
        pk_seed = bytes.fromhex(str(pk["pk_seed_hex"]))
        pk_root = bytes.fromhex(str(pk["pk_root_hex"]))
        r_bytes = bytes.fromhex(str(sig["r_hex"]))
        leaf_idx = int(sig["leaf_idx"])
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
    if "mlwe" not in public_key or "wots_merkle" not in public_key or "mlwe_sig" not in signature or "wots_merkle_sig" not in signature:
        return {"valid": False, "reason": "MISSING_HYBRID_ROOT"}
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    expected_dig = shake256_hex(msg_bytes, 32)
    sig_dig = str(signature.get("message_shake256_hex") or "")
    digest_ok = (not sig_dig) or _ct_equal(sig_dig.lower(), expected_dig)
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
_SCAN_SUFFIXES = _CODE_SUFFIXES | _CONFIG_SUFFIXES | _INFRA_SUFFIXES | _DOC_SUFFIXES
_IGNORE_DIRS = frozenset({".git", "__pycache__", "node_modules", "target", ".venv", "venv", "dist", "build"})

_BIDI_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069), (0x200E, 0x200F))
_ZERO_WIDTH_SET = frozenset({0x200B, 0x200C, 0x200D, 0x2060})
_KNOWN_STRAY_UI_TOKENS = frozenset({"\u6536\u8d77", "\u5c55\u5f00", "\u590d\u5236", "\u67e5\u770b"})

_CRYPTO_FAMILIES = {
    "CLASSICAL_ASYMMETRIC": (
        ("RSA", r"\bRSA(?:-\d{3,4}|_PKCS1|_PSS|_OAEP)?\b|node-rsa"),
        ("ECDSA", r"\bECDSA\b|\bsecp(?:256k1|256r1|384r1)\b"),
        ("ECDH", r"\bECDHE?\b"),
        ("ED25519", r"\bEd25519\b|ed25519-dalek"),
        ("X25519", r"\bX25519\b"),
        ("JWT_CLASSICAL", r"\bjsonwebtoken\b|\bPyJWT\b"),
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
    "MCELIECE": "kem",
    "HQC": "kem",
    "BIKE": "kem",
    "FRODOKEM": "kem",
    "AES_256_GCM": "ae",
    "CHACHA20": "ae",
    "SHA3_SHAKE": "xof",
    "LIBOQS_CIRCL": "other",
}


def _classify_file_kind(fp: Path) -> str:
    if fp.name in _MANIFEST_NAMES:
        return "manifest"
    if fp.suffix.lower() in _DOC_SUFFIXES:
        return "docs"
    if fp.name in _INFRA_NAMES or fp.suffix.lower() in _INFRA_SUFFIXES:
        return "infra"
    if fp.suffix.lower() in _CONFIG_SUFFIXES:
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
    if offset >= n:
        raise ValueError("DER EOF")
    tag = data[offset]
    idx = offset + 1
    if (tag & 0x1F) == 0x1F:
        while idx < n and (data[idx] & 0x80):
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
    if not raw:
        return ""
    first = raw[0]
    arcs = [first // 40, first % 40] if first < 80 else [2, first - 80]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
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
        if len(b64_body) < 16:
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

        ecc_items = [(a, lbl) for a, fam, lbl in matched if fam == "CLASSICAL_ASYMMETRIC" and not a.startswith("RSA")]
        if ecc_items and not has_rsa:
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

    lines = text.splitlines()
    in_k8s_privkey_block = False
    k8s_privkey_indent = 0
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
            if re.search(r"X25519MLKEM768|SecP\d+r1MLKEM768|X25519Kyber768", stripped, re.I):
                algo_hit = "ML_KEM" if "MLKEM" in stripped.upper() else "KYBER"
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "TLS_GROUPS", "rule_id": "KPF-INFRA-TLS-HYBRID-PQC-GROUP",
                    "severity": "note", "family": "STRUCTURED_LATTICE_PQC",
                    "algorithm": algo_hit, "asset_type": "protocol", "detail": "TLS_HYBRID_PQC_GROUP",
                    "message": f"Hybrid PQC TLS KEM group configured in {rel_path}:{line_no}",
                })
            elif re.search(r"\b(?:prime256v1|secp\d+r1|X25519|X448)\b", stripped, re.I):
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
            continue
        if in_k8s_privkey_block and indent <= k8s_privkey_indent:
            in_k8s_privkey_block = False
        if in_k8s_privkey_block:
            m_k8s_alg = re.match(r"^algorithm\s*:\s*(RSA|ECDSA)\b", stripped, re.I)
            if m_k8s_alg:
                k_alg = m_k8s_alg.group(1).upper()
                findings.append({
                    "file": rel_path, "line": line_no, "layer": "infra",
                    "category": "K8S_CERTMANAGER", "rule_id": "KPF-INFRA-K8S-CERTMANAGER-CLASSICAL",
                    "severity": "warning", "family": "CLASSICAL_ASYMMETRIC",
                    "algorithm": k_alg, "asset_type": "certificate", "detail": f"cert-manager-{k_alg}",
                    "message": f"cert-manager Certificate uses classical {k_alg} key ({rel_path}:{line_no})",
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
    scanned = 0
    infra_files_scanned = 0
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
    }
    report["migration"] = evaluate_migration_policy(report, mode="observe")
    return report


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
    """Evaluate Crypto-Agility maturity tier and enforce observe | hybrid | enforce policy."""
    norm_mode = str(mode or "observe").strip().lower()
    if norm_mode not in {"observe", "hybrid", "enforce"}:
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
    if rule_ids & {"KPF-INFRA-X509-RSA", "KPF-INFRA-X509-RSA-WEAK", "KPF-INFRA-X509-SHA1", "KPF-INFRA-X509-CLASSICAL-ECC", "KPF-INFRA-K8S-CERTMANAGER-CLASSICAL"}:
        steps.append("Migrate X.509 / cert-manager certificates off SHA-1 / RSA-<2048 and stage PQC/hybrid certificate chains.")
    if lattice_mono:
        steps.append("Break structured-lattice monoculture by adding an orthogonal hash-based (SLH-DSA/WOTS+) or code-based fallback.")
    if classical_risk and not steps:
        steps.append("Inventory classical RSA/ECDSA dependencies with --write-baseline and adopt --mode hybrid transition.")
    if not steps:
        steps.append("Perimeter and multi-basis posture are clean; keep --mode enforce active in CI.")

    return {
        "policy_mode": norm_mode,
        "current_tier": tier,
        "policy_passed": policy_passed,
        "ratchet_waiver_applied": bool(norm_mode == "hybrid" and blockers and ratchet_ok),
        "blockers": blockers,
        "recommended_steps": steps,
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


def format_compliance_certificate_md(report: Dict[str, Any], license_info: Dict[str, Any]) -> str:
    """Builds a clean Markdown CIRG Algorithm Diversity, Perimeter & Hygiene Certificate sealed with SHAKE256."""
    canonical_digest = shake256_hex(json.dumps(report, sort_keys=True, ensure_ascii=False), 32)
    hygiene = report.get("hygiene") or {}
    infra = report.get("infrastructure") or {}
    mig = report.get("migration") or {}
    ratchet = report.get("ratchet")
    lines = [
        "# KPF-432 CIRG Algorithm Diversity, Perimeter & Hygiene Certificate",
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
    if steps:
        lines.extend(["", "## Recommended Migration Steps", ""])
        for st_line in steps:
            lines.append(f"- {st_line}")
    lines.extend(["", f"Generated offline with zero external dependencies by KPF-432 v{VERSION} (SHAKE256).", ""])
    return "\n".join(lines)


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

        rep = audit_directory_diversity(tp)
        baseline = build_baseline_snapshot(rep)
        rat_unchanged = evaluate_ratchet_baseline(rep, baseline)

        # Simulate regression: new Dockerfile keygen line
        (tp / "Dockerfile").write_text("RUN openssl genrsa -out /tmp/k.pem 2048\n", encoding="utf-8")
        rep2 = audit_directory_diversity(tp)
        rat_regressed = evaluate_ratchet_baseline(rep2, baseline)
        rep2["ratchet"] = rat_regressed
        mig_hybrid = evaluate_migration_policy(rep, mode="hybrid", ratchet=rat_unchanged)
        mig_enforce = evaluate_migration_policy(rep2, mode="enforce", ratchet=rat_regressed)

        sarif = format_sarif_report(rep2)
        cbom = format_cyclonedx_cbom(rep2)
        hyg_cats = {f["category"] for f in rep["hygiene"]["findings"]}
        hygiene_ok = (
            not rep["hygiene"]["clean"]
            and "BIDI_OVERRIDE" in hyg_cats
            and "ZERO_WIDTH" in hyg_cats
            and "STRAY_CJK_UI_TOKEN" in hyg_cats
        )
        infra_rules = {f["rule_id"] for f in rep["infrastructure"]["findings"]}
        infra_details = {f.get("detail") for f in rep["infrastructure"]["findings"]}
        infra_perimeter_ok = (
            "KPF-INFRA-X509-RSA" in infra_rules
            and "RSA-2048" in infra_details
            and "KPF-INFRA-X509-PQC-READY" in infra_rules
            and "KPF-INFRA-SSH-RSA-KEY" in infra_rules
            and "ssh-rsa-2048" in infra_details
            and "KPF-INFRA-TLS-LEGACY-PROTOCOL" in infra_rules
            and "KPF-INFRA-SSH-HYBRID-KEX" in infra_rules
            and rep["infrastructure"]["hybrid_pqc_kex_detected"] is True
            and rep["infrastructure"]["pqc_certificates_detected"] is True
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
        and hygiene_ok
        and infra_perimeter_ok
        and ratchet_baseline_ok
        and tiered_policy_ok
        and sarif_ok
        and cbom_ok
        and lic_free["tier"] == "OPEN_SOURCE_CORE"
        and lic_team["tier"] == "TEAM_COMMERCIAL"
        and lic_ent["tier"] == "ENTERPRISE_SHIELD"
        and "<svg" in badge_svg
        and "KPF-432 CIRG" in badge_svg
        and "TEAM_COMMERCIAL" in cert_md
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
        "hygiene_detector_ok": hygiene_ok,
        "infra_perimeter_ok": infra_perimeter_ok,
        "ratchet_baseline_ok": ratchet_baseline_ok,
        "tiered_policy_ok": tiered_policy_ok,
        "sarif_v21_ok": sarif_ok,
        "cyclonedx_cbom_v16_ok": cbom_ok,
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
    parser.add_argument("--allow-cjk", action="store_true", help="Allow CJK characters in repository text without stray-script warnings")
    parser.add_argument("--fail-on-hygiene", action="store_true", help="Exit with code 3 if Unicode/BiDi/stray-token hygiene findings exist")
    parser.add_argument("--license-key", default="", help="Optional Polar.sh / Creem.io commercial license key (or KPF432_LICENSE_KEY env)")
    parser.add_argument("--min-score", type=float, default=0.0, help="Fail with exit code 2 if diversity score is below threshold")
    parser.add_argument("--mode", choices=("observe", "hybrid", "enforce"), default="observe", help="Crypto-agility migration gate mode (observe|hybrid|enforce)")
    parser.add_argument("--write-baseline", default="", help="Optional output JSON path for a progressive ratchet baseline snapshot")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON path to block new crypto/infra regressions (exit code 5)")
    args = parser.parse_args(argv)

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

    if args.audit:
        report = audit_directory_diversity(args.audit, allow_cjk=bool(args.allow_cjk))
        lic_val = str(args.license_key or os.environ.get("KPF432_LICENSE_KEY", "")).strip()
        lic_info = validate_license_key(lic_val)
        report["license"] = lic_info

        ratchet_res: Optional[Dict[str, Any]] = None
        if args.baseline:
            base_doc = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            ratchet_res = evaluate_ratchet_baseline(report, base_doc)
            report["ratchet"] = ratchet_res

        report["migration"] = evaluate_migration_policy(report, mode=args.mode, ratchet=ratchet_res)

        if args.write_baseline:
            _atomic_write_text(
                Path(args.write_baseline),
                json.dumps(build_baseline_snapshot(report), ensure_ascii=False, indent=2),
            )

        raw = json.dumps(report, ensure_ascii=False, indent=2)
        if args.out:
            _atomic_write_text(Path(args.out), raw)
        else:
            print(raw)
        if args.sarif:
            _atomic_write_text(Path(args.sarif), json.dumps(format_sarif_report(report), ensure_ascii=False, indent=2))
        if args.cbom:
            _atomic_write_text(Path(args.cbom), json.dumps(format_cyclonedx_cbom(report), ensure_ascii=False, indent=2))
        if args.badge:
            _atomic_write_text(Path(args.badge), render_cirg_badge_svg(report["diversity_score"], report["posture"]))
        if args.cert_md:
            _atomic_write_text(Path(args.cert_md), format_compliance_certificate_md(report, lic_info))
        if args.fail_on_hygiene and not report["hygiene"]["clean"]:
            return 3
        if ratchet_res is not None and not ratchet_res["ratchet_passed"]:
            return 5
        if not report["migration"]["policy_passed"]:
            return 4
        if float(report["diversity_score"]) < float(args.min_score):
            return 2
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
