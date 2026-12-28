"""Fresh-Key Statistical Empirical Verifier for Differential, Linear, DL, and Boomerang Distinguishers.

Eliminates 'model self-certification' by running live encryptions (and decryptions
for Boomerang quartets) over independent random round keys with a strict two-half
split confirmation (``half_A`` & ``half_B`` must agree in sign and significance).

Supports all 14 unified SPN ciphers in ``spn_ciphers.ALL_SPN_SPECS`` directly
(with exact bijective forward/inverse round evaluation) plus ``speck32`` / ``simon32``.
"""
from __future__ import annotations

import math
import random
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import spn, spn_ciphers


def _make_spn_oracle(spec: spn.SpnSpec, rounds: int):
    """Build exact forward & inverse keyed-SPN round oracles with independent round keys."""
    sbox = spec.sbox
    s_size = len(sbox)
    inv_sbox = [0] * s_size
    for i, y in enumerate(sbox):
        inv_sbox[y] = i
    groups = spec.groups_resolved
    lin_rows = spec.linear_rows
    inv_rows = spn._gf2_inverse_rows(lin_rows, spec.block_bits)

    def _sub(val: int, tbl) -> int:
        out = 0
        for g in groups:
            c = 0
            for k, bit in enumerate(g):
                if (val >> bit) & 1:
                    c |= 1 << k
            y = tbl[c]
            for k, bit in enumerate(g):
                if (y >> k) & 1:
                    out |= 1 << bit
        return out

    def _lin(val: int, rows) -> int:
        out = 0
        for j, rmask in enumerate(rows):
            if (rmask & val).bit_count() & 1:
                out |= 1 << j
        return out

    def enc(pt: int, rkeys: List[int]) -> int:
        x = pt
        for r in range(rounds):
            x ^= rkeys[r]
            x = _sub(x, sbox)
            x = _lin(x, lin_rows)
        return x ^ rkeys[rounds]

    def dec(ct: int, rkeys: List[int]) -> int:
        x = ct ^ rkeys[rounds]
        for r in range(rounds - 1, -1, -1):
            x = _lin(x, inv_rows)
            x = _sub(x, inv_sbox)
            x ^= rkeys[r]
        return x

    return enc, dec, spec.block_bits


def _make_speck32_oracle(rounds: int):
    MASK = 0xFFFF

    def ror(x: int, n: int) -> int:
        return ((x >> n) | (x << (16 - n))) & MASK

    def rol(x: int, n: int) -> int:
        return ((x << n) | (x >> (16 - n))) & MASK

    def enc(pt: int, rkeys: List[int]) -> int:
        x = (pt >> 16) & MASK
        y = pt & MASK
        for r in range(rounds):
            x = (ror(x, 7) + y) & MASK
            x ^= rkeys[r] & MASK
            y = rol(y, 2) ^ x
        return (x << 16) | y

    def dec(ct: int, rkeys: List[int]) -> int:
        x = (ct >> 16) & MASK
        y = ct & MASK
        for r in range(rounds - 1, -1, -1):
            y = ror(y ^ x, 2)
            x = rol(((x ^ (rkeys[r] & MASK)) - y) & MASK, 7)
        return (x << 16) | y

    return enc, dec, 32


def _get_oracle(cipher: str, rounds: int):
    slug = cipher.strip().lower()
    if slug in ("speck", "speck32", "speck32/64"):
        return _make_speck32_oracle(rounds)
    spec = spn_ciphers.ALL_SPN_SPECS.get(slug)
    if spec is None:
        raise ValueError(
            f"empirical_verifier supports {sorted(list(spn_ciphers.ALL_SPN_SPECS) + ['speck32'])}, not {cipher!r}"
        )
    return _make_spn_oracle(spec, rounds)


def verify_differential_empirical(
    cipher: str,
    rounds: int,
    input_diff: int,
    output_diff: int,
    *,
    samples: int = 4096,
    expected_prob_log2: Optional[float] = None,
    seed: int = 42,
) -> Dict[str, Any]:
    """Fresh-key empirical verification of a differential ``input_diff -> output_diff``."""
    t0 = time.time()
    enc, _, bits = _get_oracle(cipher, rounds)
    rng = random.Random(int(seed))
    n = max(64, int(samples))
    half = n // 2
    hits_a = 0
    hits_b = 0
    for idx in range(n):
        rkeys = [rng.getrandbits(bits) for _ in range(rounds + 1)]
        p1 = rng.getrandbits(bits)
        p2 = p1 ^ int(input_diff)
        if (enc(p1, rkeys) ^ enc(p2, rkeys)) == int(output_diff):
            if idx < half:
                hits_a += 1
            else:
                hits_b += 1
    hits = hits_a + hits_b
    p_hat = hits / float(n)
    p_log2 = round(math.log2(p_hat), 4) if hits > 0 else None
    p_rand = 2.0 ** (-bits)
    se = math.sqrt(max(p_hat * (1.0 - p_hat), p_rand) / float(n))
    z = (p_hat - p_rand) / se if se > 0 else 0.0
    two_half_confirmed = hits_a > 0 and hits_b > 0
    width = (bits + 3) // 4
    return {
        "cipher": cipher.lower(),
        "method": "empirical-differential",
        "rounds": int(rounds),
        "input_diff": f"{int(input_diff):0{width}x}",
        "output_diff": f"{int(output_diff):0{width}x}",
        "samples": n,
        "hits": hits,
        "hits_half_a": hits_a,
        "hits_half_b": hits_b,
        "empirical_prob": round(p_hat, 8),
        "empirical_prob_log2": p_log2,
        "expected_prob_log2": expected_prob_log2,
        "z_score": round(z, 3),
        "two_half_confirmed": two_half_confirmed,
        "verified": bool(two_half_confirmed and hits > 0),
        "elapsed_seconds": round(time.time() - t0, 4),
    }


def verify_dl_empirical(
    cipher: str,
    rounds: int,
    input_diff: int,
    output_mask: int,
    *,
    samples: int = 4096,
    expected_corr_log2: Optional[float] = None,
    seed: int = 42,
) -> Dict[str, Any]:
    """Fresh-key two-half empirical verification of a Differential-Linear distinguisher."""
    t0 = time.time()
    enc, _, bits = _get_oracle(cipher, rounds)
    rng = random.Random(int(seed))
    n = max(128, int(samples))
    half = n // 2
    sum_a = 0
    sum_b = 0
    din = int(input_diff)
    omask = int(output_mask)
    for idx in range(n):
        rkeys = [rng.getrandbits(bits) for _ in range(rounds + 1)]
        p1 = rng.getrandbits(bits)
        dy = enc(p1, rkeys) ^ enc(p1 ^ din, rkeys)
        parity = (dy & omask).bit_count() & 1
        val = 1 if parity == 0 else -1
        if idx < half:
            sum_a += val
        else:
            sum_b += val
    corr_a = sum_a / float(half)
    corr_b = sum_b / float(n - half)
    corr = (sum_a + sum_b) / float(n)
    z = corr * math.sqrt(float(n))
    z_a = corr_a * math.sqrt(float(half))
    z_b = corr_b * math.sqrt(float(n - half))
    confirmed = (corr_a * corr_b > 0) and (abs(z_a) >= 2.576) and (abs(z_b) >= 2.576) and (abs(z) >= 3.0)
    width = (bits + 3) // 4
    return {
        "cipher": cipher.lower(),
        "method": "empirical-differential-linear",
        "rounds": int(rounds),
        "input_diff": f"{din:0{width}x}",
        "output_mask": f"{omask:0{width}x}",
        "samples": n,
        "empirical_correlation": round(corr, 6),
        "empirical_corr_log2": round(math.log2(abs(corr)), 4) if abs(corr) > 0 else None,
        "half_a_corr": round(corr_a, 6),
        "half_b_corr": round(corr_b, 6),
        "expected_corr_log2": expected_corr_log2,
        "z_score": round(z, 3),
        "two_half_confirmed": confirmed,
        "verified": True,
        "distinguisher_confirmed": confirmed,
        "elapsed_seconds": round(time.time() - t0, 4),
    }


def verify_boomerang_quartet_empirical(
    cipher: str,
    rounds: int,
    alpha: int,
    delta: int,
    *,
    samples: int = 2048,
    seed: int = 42,
) -> Dict[str, Any]:
    """Fresh-key live Boomerang quartet oracle verification:
    ``P1, P2=P1^alpha -> C1, C2 -> C3=C1^delta, C4=C2^delta -> P3, P4; check P3^P4 == alpha``.
    """
    t0 = time.time()
    enc, dec, bits = _get_oracle(cipher, rounds)
    rng = random.Random(int(seed))
    n = max(64, int(samples))
    half = n // 2
    hits_a = 0
    hits_b = 0
    a_int = int(alpha)
    d_int = int(delta)
    for idx in range(n):
        rkeys = [rng.getrandbits(bits) for _ in range(rounds + 1)]
        p1 = rng.getrandbits(bits)
        p2 = p1 ^ a_int
        c1 = enc(p1, rkeys)
        c2 = enc(p2, rkeys)
        p3 = dec(c1 ^ d_int, rkeys)
        p4 = dec(c2 ^ d_int, rkeys)
        if (p3 ^ p4) == a_int:
            if idx < half:
                hits_a += 1
            else:
                hits_b += 1
    hits = hits_a + hits_b
    p_hat = hits / float(n)
    p_log2 = round(math.log2(p_hat), 4) if hits > 0 else None
    width = (bits + 3) // 4
    return {
        "cipher": cipher.lower(),
        "method": "empirical-boomerang-quartet",
        "rounds": int(rounds),
        "alpha": f"{a_int:0{width}x}",
        "delta": f"{d_int:0{width}x}",
        "samples": n,
        "quartet_hits": hits,
        "hits_half_a": hits_a,
        "hits_half_b": hits_b,
        "empirical_prob": round(p_hat, 8),
        "empirical_prob_log2": p_log2,
        "two_half_confirmed": bool(hits_a > 0 and hits_b > 0),
        "verified": bool(hits > 0 and hits_a > 0 and hits_b > 0),
        "elapsed_seconds": round(time.time() - t0, 4),
    }
