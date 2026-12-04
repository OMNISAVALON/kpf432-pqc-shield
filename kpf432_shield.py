#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KPF-432 Multi-Basis PQC Shield, CBOM/SARIF Diversity & Unicode Hygiene CLI (v1.1.0)
===================================================================================
100% pure Python 3.12 stdlib (0 external packages, 0 network calls, 0 tracking):
- Standard FIPS 202 SHAKE256 XOF & digest via Python stdlib hashlib.shake_256
- Root 1: Structured algebraic lattice Module-LWE / Module-SIS (q=8380417, n=256, k=4, l=4, NTT)
- Root 2: Stateful hash-tree WOTS+ (w=16, L=67) + Merkle tree (H=6, 64 one-time leaves)
- Strict Dual-Orthogonal Conjunction (requires BOTH independent roots to pass)
- CIRG Algorithm Diversity Auditor + CycloneDX 1.6 CBOM + SARIF 2.1.0 export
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


VERSION = "1.1.0"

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
    ".c", ".h", ".cpp", ".hpp", ".cs", ".rb", ".php", ".html",
})
_CONFIG_SUFFIXES = frozenset({
    ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".conf", ".env", ".pem", ".crt", ".avl",
})
_DOC_SUFFIXES = frozenset({".md", ".txt", ".rst", ".adoc"})
_MANIFEST_NAMES = frozenset({
    "package.json", "package-lock.json", "Cargo.toml", "Cargo.lock",
    "requirements.txt", "pyproject.toml", "go.mod", "pom.xml",
    "build.gradle", "Gemfile", "composer.json",
})
_SPECIAL_CODE_NAMES = frozenset({"Dockerfile", "Makefile", "Jenkinsfile"})
_SCAN_SUFFIXES = _CODE_SUFFIXES | _CONFIG_SUFFIXES | _DOC_SUFFIXES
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
    if fp.suffix.lower() in _CONFIG_SUFFIXES:
        return "config"
    return "code"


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
    hygiene_findings: List[Dict[str, Any]] = []
    scanned = 0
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

            scanned += 1
            rel = str(fp.relative_to(root)).replace("\\", "/")
            fkind = _classify_file_kind(fp)
            bucket = doc_hits if fkind == "docs" else active_hits

            hyg = scan_text_unicode_hygiene(text, rel, fkind, allow_cjk=allow_cjk)
            if hyg:
                hygiene_findings.extend(hyg)

            matched_file = False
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
                                line_findings.append({
                                    "file": rel,
                                    "line": line_no,
                                    "file_kind": fkind,
                                    "family": fam,
                                    "algorithm": label,
                                    "rule_id": f"KPF-{fam}-{label}",
                                    "snippet": line_str.strip()[:120],
                                })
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

    return {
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
        "findings": line_findings,
        "hygiene": {
            "clean": len(hygiene_findings) == 0,
            "error_count": hygiene_errors,
            "warning_count": hygiene_warnings,
            "allow_cjk": allow_cjk,
            "findings": hygiene_findings[:200],
        },
    }


def format_sarif_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Export CIRG posture + Unicode BiDi hygiene findings as SARIF 2.1.0."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    posture = str(report.get("posture") or "")
    classical_risk = bool(report.get("classical_exposure_risk"))
    lattice_mono = bool(report.get("lattice_monoculture_risk"))

    def ensure_rule(rule_id: str, short_desc: str, level: str) -> None:
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": level},
            }

    for fnd in report.get("findings") or []:
        fam = fnd.get("family", "")
        fkind = fnd.get("file_kind", "code")
        if fkind == "docs" and report.get("scoring_basis") == "code_and_manifests":
            continue
        if fam == "CLASSICAL_ASYMMETRIC" and (classical_risk or posture != "POLYPHONIC_MULTI_BASIS_READY"):
            rid = str(fnd["rule_id"])
            lvl = "error" if classical_risk else "warning"
            ensure_rule(rid, "Classical asymmetric cryptography exposed to quantum Shor-style breaks", lvl)
            results.append({
                "ruleId": rid,
                "level": lvl,
                "message": {"text": f"Detected {fnd['algorithm']} in {fkind} ({fnd['file']}:{fnd['line']})"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(fnd["file"])},
                        "region": {"startLine": int(fnd["line"])},
                    }
                }],
            })
        elif fam == "STRUCTURED_LATTICE_PQC" and lattice_mono:
            rid = "KPF-CIRG-LATTICE-MONOCULTURE"
            ensure_rule(rid, "Structured-lattice PQC used without an orthogonal non-lattice backup", "warning")
            results.append({
                "ruleId": rid,
                "level": "warning",
                "message": {"text": f"Lattice monoculture risk: {fnd['algorithm']} without hash-based/code-based diversity ({fnd['file']}:{fnd['line']})"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(fnd["file"])},
                        "region": {"startLine": int(fnd["line"])},
                    }
                }],
            })

    for hyg in (report.get("hygiene") or {}).get("findings") or []:
        rid = str(hyg["rule_id"])
        lvl = "error" if hyg.get("severity") == "error" else "warning"
        ensure_rule(rid, "Unicode BiDi override (CVE-2021-42574), zero-width char, or stray script token", lvl)
        results.append({
            "ruleId": rid,
            "level": lvl,
            "message": {"text": str(hyg.get("message") or rid)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(hyg["file"])},
                    "region": {"startLine": int(hyg["line"]), "startColumn": int(hyg["col"])},
                }
            }],
        })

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
    """Export detected cryptographic algorithms as a CycloneDX 1.6 CBOM JSON document."""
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
                "properties": [
                    {"name": "kpf432:diversityScore", "value": str(report.get("diversity_score", 0.0))},
                    {"name": "kpf432:posture", "value": str(report.get("posture", ""))},
                    {"name": "kpf432:scoringBasis", "value": str(report.get("scoring_basis", ""))},
                ],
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
    """Builds a clean Markdown CIRG Algorithm Diversity & Hygiene Certificate sealed with SHAKE256."""
    canonical_digest = shake256_hex(json.dumps(report, sort_keys=True, ensure_ascii=False), 32)
    hygiene = report.get("hygiene") or {}
    lines = [
        "# KPF-432 CIRG Algorithm Diversity & Hygiene Certificate",
        "",
        f"- **Target:** `{report.get('target', '')}` (`scoring_basis`: `{report.get('scoring_basis', 'code_and_manifests')}`)",
        f"- **Diversity Score (0-100):** **{report.get('diversity_score', 0.0)}**",
        f"- **Cryptographic Posture:** `{report.get('posture', '')}`",
        f"- **Lattice Monoculture Risk:** `{report.get('lattice_monoculture_risk', False)}`",
        f"- **Classical Quantum Exposure:** `{report.get('classical_exposure_risk', False)}`",
        f"- **Polyphonic Hybrid Ready:** `{report.get('polyphonic_hybrid_ready', False)}`",
        f"- **Unicode / BiDi Hygiene (CVE-2021-42574):** `clean={hygiene.get('clean', True)}` (`errors={hygiene.get('error_count', 0)}`, `warnings={hygiene.get('warning_count', 0)}`)",
        f"- **License Tier:** `{license_info.get('tier', 'OPEN_SOURCE_CORE')}` (Commercial Authorized: `{license_info.get('commercial_authorized', False)}`)",
        f"- **Report Seal (SHAKE256-256):** `{canonical_digest}`",
        "",
        "## Detected Cryptographic Families",
        "",
        "| Family | Detected | Algorithms |",
        "| :--- | :---: | :--- |",
    ]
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
    lines.extend(["", f"Generated offline with zero external dependencies by KPF-432 v{VERSION} (SHAKE256).", ""])
    return "\n".join(lines)


def run_self_test() -> Dict[str, Any]:
    import tempfile

    shake_kat_ok = (
        shake256_hex(b"", 32)
        == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    )

    kp = hybrid_keygen(b"kpf432-v110-standalone-self-test")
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

    # Unicode BiDi hygiene + SARIF + CBOM check in temp dir
    with tempfile.TemporaryDirectory() as tmpd:
        tp = Path(tmpd)
        (tp / "sample.py").write_text(
            "# Uses ML-KEM-768 and \u202eBiDi\u200bSample\n"
            "# stray token: \u6536\u8d77\n",
            encoding="utf-8",
        )
        rep = audit_directory_diversity(tp)
        sarif = format_sarif_report(rep)
        cbom = format_cyclonedx_cbom(rep)
        hyg_cats = {f["category"] for f in rep["hygiene"]["findings"]}
        hygiene_ok = (
            not rep["hygiene"]["clean"]
            and "BIDI_OVERRIDE" in hyg_cats
            and "ZERO_WIDTH" in hyg_cats
            and "STRAY_CJK_UI_TOKEN" in hyg_cats
        )
        sarif_ok = sarif.get("version") == "2.1.0" and len(sarif["runs"][0]["results"]) >= 3
        cbom_ok = cbom.get("bomFormat") == "CycloneDX" and cbom.get("specVersion") == "1.6" and len(cbom["components"]) >= 1

    lic_free = validate_license_key("")
    lic_team = validate_license_key("KPF432-TEAM-VERIFIED0001")
    lic_ent = validate_license_key("KPF432-ENT-VERIFIED0001")
    badge_svg = render_cirg_badge_svg(100.0, "POLYPHONIC_MULTI_BASIS_READY")
    cert_md = format_compliance_certificate_md(
        {"target": "self-test", "diversity_score": 100.0, "posture": "POLYPHONIC_MULTI_BASIS_READY", "families": {}, "hygiene": {"clean": True, "error_count": 0, "warning_count": 0}},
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
        if float(report["diversity_score"]) < float(args.min_score):
            return 2
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
