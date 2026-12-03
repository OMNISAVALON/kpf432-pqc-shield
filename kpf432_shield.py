#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KPF-432 Multi-Basis Hybrid PQC Shield & CIRG Crypto-Agility CLI
================================================================
100% pure Python stdlib (0 external packages, 0 network calls, 0 tracking):
- Canonical AGLS-432-Phi 256-bit Golden Lattice digest (bit-identical to Rust WASM32)
- Root 1: Structured algebraic lattice Module-LWE / Module-SIS (q=8380417, n=256, NTT)
- Root 2: Stateless hash-tree WOTS+ (w=16, L=67) + Merkle tree (H=4, 16 leaves)
- Dual-Orthogonal Hybrid Verification (requires BOTH roots to pass)
- CIRG Algorithm Diversity & Lattice-Monoculture Auditor (0..100 readiness index)

Author: Ihor Dietochevskyi (OMNISAVALON)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import re
import struct
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


PHI_64 = 0x9E3779B97F4A7C15
HARM_432_64 = 0x01B004329E3779B9
EULER_64 = 0xB7E151628AED2A6B
PI_PHASE_64 = 0x243F6A8885A308D3
MASK_64 = 0xFFFFFFFFFFFFFFFF
FIB_SHIFTS = (5, 8, 13, 21, 34, 55, 13, 21, 34)

LATTICE_N = 256
LATTICE_Q = 8_380_417
LATTICE_PSI = 1753
LATTICE_PSI_INV = 731_434
LATTICE_N_INV = 8_347_681
LATTICE_K = 2
LATTICE_L = 2
LATTICE_ETA = 2
LATTICE_TAU = 24
LATTICE_BETA = 48
LATTICE_GAMMA1 = 131_072

WOTS_N = 32
WOTS_W = 16
WOTS_W_MAX = 15
WOTS_LEN = 67
MERKLE_HEIGHT = 4
MERKLE_LEAVES = 16


def _rotl64(val: int, shift: int) -> int:
    s = shift & 63
    return ((val << s) | (val >> (64 - s))) & MASK_64


def agls_432_phi_bytes(data: Union[bytes, str]) -> bytes:
    """Canonical 256-bit AGLS-432-Phi digest (matches core/avalon_web8_codecs.py & Rust WASM32)."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    s0 = (PHI_64 ^ (len(raw) * 432)) & MASK_64
    s1 = HARM_432_64
    s2 = EULER_64
    s3 = PI_PHASE_64

    for idx, b in enumerate(raw):
        mix = ((b + 1) * PHI_64 + (idx + 432) * HARM_432_64) & MASK_64
        lane = idx & 3
        if lane == 0:
            s0 = _rotl64((s0 + mix) & MASK_64, 13) ^ s2
            s1 = (s1 + s0) & MASK_64
        elif lane == 1:
            s1 = (_rotl64(s1 ^ mix, 21) + s3) & MASK_64
            s2 = (s2 ^ s1) & MASK_64
        elif lane == 2:
            s2 = _rotl64((s2 + mix) & MASK_64, 34) ^ s0
            s3 = (s3 + s2) & MASK_64
        else:
            s3 = (_rotl64(s3 ^ mix, 55) + s1) & MASK_64
            s0 = (s0 ^ s3) & MASK_64

    for fib_shift in FIB_SHIFTS:
        s0 = (_rotl64(s0, fib_shift) + s1 * PHI_64) & MASK_64
        s1 = (_rotl64(s1 ^ s0, fib_shift) + s2 * HARM_432_64) & MASK_64
        s2 = (_rotl64(s2 + s1, fib_shift) ^ (s3 * EULER_64)) & MASK_64
        s3 = (_rotl64(s3 ^ s2, fib_shift) + s0 * PI_PHASE_64) & MASK_64

    return struct.pack("<4Q", s0, s1, s2, s3)


def agls_432_phi_hex(data: Union[bytes, str]) -> str:
    return agls_432_phi_bytes(data).hex()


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
# ROOT 1: STRUCTURED ALGEBRAIC LATTICE (MODULE-LWE / NTT q=8380417)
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
    chunks: List[bytes] = []
    counter = 0
    total = 0
    while total < out_len:
        blk = agls_432_phi_bytes(seed + b"::" + label + b"::" + struct.pack("<I", counter))
        chunks.append(blk)
        total += len(blk)
        counter += 1
    return b"".join(chunks)[:out_len]


def _expand_mat_a(rho: bytes) -> List[List[List[int]]]:
    mat: List[List[List[int]]] = []
    for i in range(LATTICE_K):
        row: List[List[int]] = []
        for j in range(LATTICE_L):
            stream = _xof(rho, f"A:{i}:{j}".encode("ascii"), LATTICE_N * 4)
            row.append([int.from_bytes(stream[4 * k : 4 * k + 4], "little") % LATTICE_Q for k in range(LATTICE_N)])
        mat.append(row)
    return mat


def _sample_eta(seed: bytes, tag: str, count: int) -> List[List[int]]:
    span = 2 * LATTICE_ETA + 1
    out: List[List[int]] = []
    for idx in range(count):
        st = _xof(seed, f"{tag}:{idx}".encode("ascii"), LATTICE_N * 2)
        out.append([(int.from_bytes(st[2 * k : 2 * k + 2], "little") % span) - LATTICE_ETA for k in range(LATTICE_N)])
    return out


def _sample_gamma1(seed: bytes, nonce: int, count: int) -> List[List[int]]:
    span = 2 * LATTICE_GAMMA1 - 1
    out: List[List[int]] = []
    for idx in range(count):
        st = _xof(seed, f"MASK:{nonce}:{idx}".encode("ascii"), LATTICE_N * 4)
        out.append([(int.from_bytes(st[4 * k : 4 * k + 4], "little") % span) - (LATTICE_GAMMA1 - 1) for k in range(LATTICE_N)])
    return out


def _sample_challenge(c_seed: bytes) -> List[int]:
    c = [0] * LATTICE_N
    st = _xof(c_seed, b"CHALLENGE_TAU", 1024)
    used = set()
    pos = 0
    while len(used) < LATTICE_TAU and pos + 2 <= len(st):
        idx = int.from_bytes(st[pos : pos + 2], "little") % LATTICE_N
        sign_bit = st[pos] & 1
        pos += 2
        if idx not in used:
            used.add(idx)
            c[idx] = -1 if sign_bit else 1
    k = 0
    while len(used) < LATTICE_TAU and k < LATTICE_N:
        if k not in used:
            used.add(k)
            c[k] = 1
        k += 1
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
    rho = agls_432_phi_bytes(b"VRM_LWE_RHO::" + seed_bytes)
    s_seed = agls_432_phi_bytes(b"VRM_LWE_S::" + seed_bytes)
    k_seed = agls_432_phi_bytes(b"VRM_LWE_K::" + seed_bytes)
    mat_a = _expand_mat_a(rho)
    s1 = _sample_eta(s_seed, "S1", LATTICE_L)
    s2 = _sample_eta(s_seed, "S2", LATTICE_K)
    as1 = _mat_vec_mul(mat_a, s1)
    t = [_poly_add(a, b) for a, b in zip(as1, s2)]
    t_bytes = _pack_mod_q(t)
    pk_b64 = _b64u_encode(rho + t_bytes)
    key_id = agls_432_phi_hex(rho + t_bytes)[:24]
    return {
        "public_key": {
            "scheme": "AVALON-MLWE-256-Q8380417",
            "key_id": key_id,
            "rho_hex": rho.hex(),
            "t_b64": _b64u_encode(t_bytes),
            "pk_b64": pk_b64,
        },
        "secret_key": {
            "scheme": "AVALON-MLWE-256-Q8380417",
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
    msg_hash = agls_432_phi_bytes(msg_bytes)
    mask_seed = agls_432_phi_bytes(k_seed + msg_hash)
    bound = LATTICE_GAMMA1 - LATTICE_BETA
    for nonce in range(1, 256):
        y1 = _sample_gamma1(mask_seed, nonce * 2, LATTICE_L)
        y2 = _sample_gamma1(mask_seed, nonce * 2 + 1, LATTICE_K)
        ay1 = _mat_vec_mul(mat_a, y1)
        w = [_poly_add(a, b) for a, b in zip(ay1, y2)]
        w_bytes = _pack_mod_q(w)
        c_seed = agls_432_phi_bytes(rho + t_bytes + w_bytes + msg_hash)
        c_poly = _sample_challenge(c_seed)
        cs1 = [_poly_mul(c_poly, p) for p in s1]
        cs2 = [_poly_mul(c_poly, p) for p in s2]
        z1 = [[_centered_mod_q(y1[i][k] + cs1[i][k]) for k in range(LATTICE_N)] for i in range(LATTICE_L)]
        z2 = [[_centered_mod_q(y2[i][k] + cs2[i][k]) for k in range(LATTICE_N)] for i in range(LATTICE_K)]
        nz1, nz2 = _inf_norm(z1), _inf_norm(z2)
        if nz1 < bound and nz2 < bound:
            return {
                "scheme": "AVALON-MLWE-256-Q8380417",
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
    msg_hash = agls_432_phi_bytes(msg_bytes)
    recomputed = agls_432_phi_bytes(rho + t_bytes + w_prime_bytes + msg_hash).hex()
    matched = _ct_equal(c_seed_hex, recomputed)
    return {"valid": matched, "reason": "VERIFIED" if matched else "CHALLENGE_MISMATCH"}


# =============================================================================
# ROOT 2: STATELESS HASH-BASED WOTS+ / MERKLE (ZERO LATTICES)
# =============================================================================


def _wots_f(pk_seed: bytes, leaf_idx: int, chain_idx: int, step_idx: int, val32: bytes) -> bytes:
    return agls_432_phi_bytes(
        b"KPF432_F" + pk_seed + struct.pack("<HHH", leaf_idx, chain_idx, step_idx) + val32
    )


def _wots_sk(sk_seed: bytes, pk_seed: bytes, leaf_idx: int, chain_idx: int) -> bytes:
    return agls_432_phi_bytes(
        b"KPF432_S" + sk_seed + pk_seed + struct.pack("<HH", leaf_idx, chain_idx)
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
    return agls_432_phi_bytes(b"KPF432_N" + pk_seed + struct.pack("<HH", height, index) + left32 + right32)


def _wots_pk_leaf(sk_seed: bytes, pk_seed: bytes, leaf_idx: int) -> bytes:
    chains = [
        _wots_chain(pk_seed, leaf_idx, c_idx, 0, WOTS_W_MAX, _wots_sk(sk_seed, pk_seed, leaf_idx, c_idx))
        for c_idx in range(WOTS_LEN)
    ]
    return agls_432_phi_bytes(b"KPF432_L" + pk_seed + struct.pack("<H", leaf_idx) + b"".join(chains))


def _build_merkle_levels(sk_seed: bytes, pk_seed: bytes) -> List[List[bytes]]:
    cur = [_wots_pk_leaf(sk_seed, pk_seed, idx) for idx in range(MERKLE_LEAVES)]
    levels: List[List[bytes]] = [cur]
    for h in range(1, MERKLE_HEIGHT + 1):
        nxt = [_merkle_node(pk_seed, h, i // 2, cur[i], cur[i + 1]) for i in range(0, len(cur), 2)]
        levels.append(nxt)
        cur = nxt
    return levels


def wots_keygen(seed_bytes: bytes) -> Dict[str, Any]:
    sk_seed = agls_432_phi_bytes(b"KPF432_SK_SEED::" + seed_bytes)
    sk_prf = agls_432_phi_bytes(b"KPF432_SK_PRF::" + seed_bytes)
    pk_seed = agls_432_phi_bytes(b"KPF432_PK_SEED::" + seed_bytes)
    levels = _build_merkle_levels(sk_seed, pk_seed)
    pk_root = levels[MERKLE_HEIGHT][0]
    key_id = agls_432_phi_hex(pk_seed + pk_root)[:24]
    return {
        "public_key": {
            "scheme": "AVALON-WOTSP-MERKLE-H4-W16",
            "key_id": key_id,
            "pk_seed_hex": pk_seed.hex(),
            "pk_root_hex": pk_root.hex(),
            "merkle_height": MERKLE_HEIGHT,
            "wots_w": WOTS_W,
            "wots_chains": WOTS_LEN,
        },
        "secret_key": {
            "scheme": "AVALON-WOTSP-MERKLE-H4-W16",
            "key_id": key_id,
            "sk_seed_hex": sk_seed.hex(),
            "sk_prf_hex": sk_prf.hex(),
            "pk_seed_hex": pk_seed.hex(),
            "pk_root_hex": pk_root.hex(),
            "levels_b64": [[_b64u_encode(n) for n in lvl] for lvl in levels],
        },
    }


def wots_sign(sk: Dict[str, Any], msg_bytes: bytes) -> Dict[str, Any]:
    sk_seed = bytes.fromhex(str(sk["sk_seed_hex"]))
    sk_prf = bytes.fromhex(str(sk["sk_prf_hex"]))
    pk_seed = bytes.fromhex(str(sk["pk_seed_hex"]))
    pk_root = bytes.fromhex(str(sk["pk_root_hex"]))
    msg_hash = agls_432_phi_bytes(msg_bytes)
    r_bytes = agls_432_phi_bytes(b"KPF432_R::" + sk_prf + msg_hash)
    m_dig = agls_432_phi_bytes(b"KPF432_MSG::" + r_bytes + pk_seed + pk_root + msg_hash)
    leaf_idx = int.from_bytes(r_bytes[:2], "little") % MERKLE_LEAVES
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
        "scheme": "AVALON-WOTSP-MERKLE-H4-W16",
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
    msg_hash = agls_432_phi_bytes(msg_bytes)
    m_dig = agls_432_phi_bytes(b"KPF432_MSG::" + r_bytes + pk_seed + pk_root + msg_hash)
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
    cur = agls_432_phi_bytes(b"KPF432_L" + pk_seed + struct.pack("<H", leaf_idx) + pk_chains)
    n_idx = leaf_idx
    for h in range(MERKLE_HEIGHT):
        sib = auth_bytes[h * WOTS_N : (h + 1) * WOTS_N]
        p_idx = n_idx >> 1
        cur = _merkle_node(pk_seed, h + 1, p_idx, cur, sib) if (n_idx & 1) == 0 else _merkle_node(pk_seed, h + 1, p_idx, sib, cur)
        n_idx = p_idx
    matched = _ct_equal(cur.hex(), pk_root.hex())
    return {"valid": matched, "reason": "VERIFIED" if matched else "MERKLE_ROOT_MISMATCH", "leaf_idx": leaf_idx}


# =============================================================================
# DUAL-ORTHOGONAL HYBRID SHIELD & CIRG ALGORITHM DIVERSITY AUDIT
# =============================================================================

SUITE_ID = "KPF432-HYBRID-MLWE-WOTSMERKLE"


def hybrid_keygen(seed_bytes: Optional[bytes] = None) -> Dict[str, Any]:
    master = bytes(seed_bytes) if seed_bytes else os.urandom(32)
    mlwe_kp = mlwe_keygen(agls_432_phi_bytes(b"KPF432_HYBRID_MLWE::" + master))
    wots_kp = wots_keygen(agls_432_phi_bytes(b"KPF432_HYBRID_WOTS::" + master))
    key_id = agls_432_phi_hex(f"{mlwe_kp['public_key']['key_id']}:{wots_kp['public_key']['key_id']}")[:24]
    return {
        "public_key": {
            "suite_id": SUITE_ID,
            "dual_root_policy": "AND_BOTH_ORTHOGONAL_ROOTS",
            "key_id": key_id,
            "orthogonal_assumptions": ["STRUCTURED_MODULE_LWE_NTT", "STATELESS_HASH_TREE_WOTSP_MERKLE"],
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
    return {
        "suite_id": SUITE_ID,
        "dual_root_policy": "AND_BOTH_ORTHOGONAL_ROOTS",
        "key_id": str(secret_key.get("key_id") or ""),
        "message_agls_hex": agls_432_phi_hex(msg_bytes),
        "orthogonal_assumptions": ["STRUCTURED_MODULE_LWE_NTT", "STATELESS_HASH_TREE_WOTSP_MERKLE"],
        "mlwe_sig": mlwe_sign(secret_key["mlwe"], msg_bytes),
        "wots_merkle_sig": wots_sign(secret_key["wots_merkle"], msg_bytes),
    }


def hybrid_verify(public_key: Dict[str, Any], message: Union[bytes, str], signature: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(public_key, dict) or not isinstance(signature, dict):
        return {"valid": False, "reason": "INVALID_HYBRID_PAYLOAD"}
    if "mlwe" not in public_key or "wots_merkle" not in public_key or "mlwe_sig" not in signature or "wots_merkle_sig" not in signature:
        return {"valid": False, "reason": "MISSING_HYBRID_ROOT"}
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    expected_agls = agls_432_phi_hex(msg_bytes)
    sig_agls = str(signature.get("message_agls_hex") or "")
    digest_ok = (not sig_agls) or _ct_equal(sig_agls.lower(), expected_agls)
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


_SCAN_SUFFIXES = frozenset({
    ".py", ".rs", ".js", ".mjs", ".ts", ".json", ".yaml", ".yml",
    ".toml", ".md", ".txt", ".html", ".avl", ".cfg", ".ini",
})
_IGNORE_DIRS = frozenset({".git", "__pycache__", "node_modules", "target", ".venv", "venv"})
_CRYPTO_FAMILIES = {
    "CLASSICAL_ASYMMETRIC": (
        ("RSA", r"\bRSA(?:-\d{3,4}|_PKCS1|_PSS|_OAEP)?\b"),
        ("ECDSA", r"\bECDSA\b"),
        ("ECDH", r"\bECDHE?\b"),
        ("ED25519", r"\bEd25519\b"),
        ("X25519", r"\bX25519\b"),
        ("SECP256", r"\bsecp(?:256k1|256r1|384r1)\b"),
    ),
    "STRUCTURED_LATTICE_PQC": (
        ("MODULE_LWE", r"\bModule-?LWE\b|\bMLWE\b"),
        ("ML_KEM", r"\bML-?KEM(?:-\d+)?\b"),
        ("KYBER", r"\bKyber(?:512|768|1024)?\b"),
        ("ML_DSA", r"\bML-?DSA(?:-\d+)?\b"),
        ("DILITHIUM", r"\bDilithium\d?\b"),
        ("FALCON", r"\bFalcon-?(?:512|1024)\b"),
        ("NTRU", r"\bNTRU(?:Prime)?\b"),
    ),
    "HASH_BASED_PQC": (
        ("WOTS_PLUS", r"\bWOTS\+?|\bWOTSP\b"),
        ("SLH_DSA", r"\bSLH-?DSA\b"),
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
        ("AGLS_432_PHI", r"\bAGLS-?432(?:-?Phi)?\b"),
        ("SHA3_SHAKE", r"\bSHA-?3\b|\bSHAKE(?:128|256)\b"),
    ),
}


def audit_directory_diversity(target_dir: Union[str, Path], *, max_files: int = 400) -> Dict[str, Any]:
    root = Path(target_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {root}")
    hits: Dict[str, Dict[str, List[str]]] = {fam: {} for fam in _CRYPTO_FAMILIES}
    scanned = 0
    crypto_files = 0
    for cur_root, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORE_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            if scanned >= max_files:
                break
            fp = Path(cur_root) / fname
            if fp.suffix.lower() not in _SCAN_SUFFIXES:
                continue
            try:
                if fp.stat().st_size > 512_000:
                    continue
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            scanned += 1
            rel = str(fp.relative_to(root)).replace("\\", "/")
            matched_file = False
            for fam, pats in _CRYPTO_FAMILIES.items():
                for label, rx in pats:
                    if re.search(rx, text, re.IGNORECASE):
                        matched_file = True
                        hits[fam].setdefault(label, [])
                        if rel not in hits[fam][label]:
                            hits[fam][label].append(rel)
            if matched_file:
                crypto_files += 1
        if scanned >= max_files:
            break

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

    return {
        "auditor": "KPF-432 CIRG Diversity Scanner",
        "target": str(root.name),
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
            }
            for fam, items in hits.items()
        },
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
    digest_prefix = agls_432_phi_hex(clean.encode("utf-8"))[:16]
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
    """Builds a clean Markdown CIRG Algorithm Diversity Compliance Certificate sealed with AGLS-432-Phi."""
    canonical_digest = agls_432_phi_hex(json.dumps(report, sort_keys=True, ensure_ascii=False))
    lines = [
        "# KPF-432 CIRG Algorithm Diversity Compliance Certificate",
        "",
        f"- **Target:** `{report.get('target', '')}`",
        f"- **Diversity Score (0-100):** **{report.get('diversity_score', 0.0)}**",
        f"- **Cryptographic Posture:** `{report.get('posture', '')}`",
        f"- **Lattice Monoculture Risk:** `{report.get('lattice_monoculture_risk', False)}`",
        f"- **Classical Quantum Exposure:** `{report.get('classical_exposure_risk', False)}`",
        f"- **Polyphonic Hybrid Ready:** `{report.get('polyphonic_hybrid_ready', False)}`",
        f"- **License Tier:** `{license_info.get('tier', 'OPEN_SOURCE_CORE')}` (Commercial Authorized: `{license_info.get('commercial_authorized', False)}`)",
        f"- **Report Seal (AGLS-432-Phi):** `{canonical_digest}`",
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
    lines.extend(["", "Generated offline with zero external dependencies by OMNISAVALON KPF-432.", ""])
    return "\n".join(lines)


def run_self_test() -> Dict[str, Any]:
    kp = hybrid_keygen(b"kpf432-standalone-self-test")
    msg = b"CIRG Algorithm Diversity: Module-LWE AND WOTS+/Merkle"
    sig = hybrid_sign(kp["secret_key"], msg)
    ver_ok = hybrid_verify(kp["public_key"], msg, sig)

    bad_lattice = json.loads(json.dumps(sig))
    bad_lattice["mlwe_sig"]["c_seed_hex"] = ("0" if bad_lattice["mlwe_sig"]["c_seed_hex"][0] != "0" else "1") + bad_lattice["mlwe_sig"]["c_seed_hex"][1:]
    ver_bad_lattice = hybrid_verify(kp["public_key"], msg, bad_lattice)

    bad_wots = json.loads(json.dumps(sig))
    bad_wots["wots_merkle_sig"]["r_hex"] = ("0" if bad_wots["wots_merkle_sig"]["r_hex"][0] != "0" else "1") + bad_wots["wots_merkle_sig"]["r_hex"][1:]
    ver_bad_wots = hybrid_verify(kp["public_key"], msg, bad_wots)

    lic_free = validate_license_key("")
    lic_team = validate_license_key("KPF432-TEAM-VERIFIED0001")
    lic_ent = validate_license_key("KPF432-ENT-VERIFIED0001")
    badge_svg = render_cirg_badge_svg(100.0, "POLYPHONIC_MULTI_BASIS_READY")
    cert_md = format_compliance_certificate_md(
        {"target": "self-test", "diversity_score": 100.0, "posture": "POLYPHONIC_MULTI_BASIS_READY", "families": {}},
        lic_team,
    )

    passed = (
        ver_ok["valid"] is True
        and ver_bad_lattice["valid"] is False
        and ver_bad_lattice["mlwe_valid"] is False
        and ver_bad_lattice["wots_merkle_valid"] is True
        and ver_bad_wots["valid"] is False
        and ver_bad_wots["wots_merkle_valid"] is False
        and ver_bad_wots["mlwe_valid"] is True
        and lic_free["tier"] == "OPEN_SOURCE_CORE"
        and lic_team["tier"] == "TEAM_COMMERCIAL"
        and lic_ent["tier"] == "ENTERPRISE_SHIELD"
        and "<svg" in badge_svg
        and "KPF-432 CIRG" in badge_svg
        and "TEAM_COMMERCIAL" in cert_md
    )
    return {
        "self_test_passed": passed,
        "suite_id": SUITE_ID,
        "key_id": kp["public_key"]["key_id"],
        "valid_verification": ver_ok,
        "tamper_lattice_rejected": not ver_bad_lattice["valid"],
        "tamper_wots_rejected": not ver_bad_wots["valid"],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="KPF-432 Multi-Basis Hybrid PQC Shield & CIRG Diversity Auditor")
    parser.add_argument("--self-test", action="store_true", help="Run full dual-orthogonal sign/verify & tamper self-test")
    parser.add_argument("--keygen", action="store_true", help="Generate hybrid Module-LWE + WOTS+/Merkle keypair JSON")
    parser.add_argument("--seed", default="", help="Optional deterministic seed string for keygen")
    parser.add_argument("--sign", default="", help="Path to artifact file to sign")
    parser.add_argument("--verify", default="", help="Path to artifact file to verify")
    parser.add_argument("--key", default="", help="Path to full keypair JSON (containing secret_key)")
    parser.add_argument("--pub", default="", help="Path to keypair or public_key JSON")
    parser.add_argument("--sig", default="", help="Path to signature JSON")
    parser.add_argument("--out", default="", help="Output JSON path")
    parser.add_argument("--audit", default="", help="Directory path to scan for CIRG algorithm diversity")
    parser.add_argument("--badge", default="", help="Optional output SVG badge path during --audit")
    parser.add_argument("--cert-md", default="", help="Optional output Markdown CIRG compliance certificate path during --audit")
    parser.add_argument("--license-key", default="", help="Optional Polar.sh / Creem.io commercial license key (or KPF432_LICENSE_KEY env)")
    parser.add_argument("--min-score", type=float, default=0.0, help="Fail with exit code 2 if diversity score is below threshold")
    args = parser.parse_args(argv)

    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["self_test_passed"] else 1

    if args.keygen:
        seed_b = agls_432_phi_bytes(args.seed) if args.seed else None
        kp = hybrid_keygen(seed_b)
        raw = json.dumps(kp, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).write_text(raw, encoding="utf-8")
        else:
            print(raw)
        return 0

    if args.sign:
        if not args.key:
            parser.error("--sign requires --key <keypair.json>")
        key_doc = json.loads(Path(args.key).read_text(encoding="utf-8"))
        sk = key_doc["secret_key"] if "secret_key" in key_doc else key_doc
        data = Path(args.sign).read_bytes()
        sig = hybrid_sign(sk, data)
        raw = json.dumps(sig, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).write_text(raw, encoding="utf-8")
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
        report = audit_directory_diversity(args.audit)
        lic_val = str(args.license_key or os.environ.get("KPF432_LICENSE_KEY", "")).strip()
        lic_info = validate_license_key(lic_val)
        report["license"] = lic_info
        raw = json.dumps(report, ensure_ascii=False, indent=2)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(raw, encoding="utf-8")
        else:
            print(raw)
        if args.badge:
            badge_p = Path(args.badge)
            badge_p.parent.mkdir(parents=True, exist_ok=True)
            badge_p.write_text(render_cirg_badge_svg(report["diversity_score"], report["posture"]), encoding="utf-8")
        if args.cert_md:
            cert_p = Path(args.cert_md)
            cert_p.parent.mkdir(parents=True, exist_ok=True)
            cert_p.write_text(format_compliance_certificate_md(report, lic_info), encoding="utf-8")
        if float(report["diversity_score"]) < float(args.min_score):
            return 2
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
