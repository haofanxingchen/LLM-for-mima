"""Cube Attack & Superpoly Linearity Tester for Trivium, Grain-128, and Grain-128AEAD.

Implements Dinur & Shamir's Cube Attack (EUROCRYPT 2009) and BLR linearity
testing for reduced-round stream/AEAD initialization:
1. Exact reduced-round bit evaluators aligned with the platform's verified
   reference implementations (``TriviumCipher``, ``Grain128Cipher``,
   ``Grain128AeadCipher``).
2. Cube sum ``p_I(k) = XOR_{v in C_I} f(k, v)`` over an IV/nonce cube ``I``.
3. BLR linearity test over fresh random keys: ``p(k1) ^ p(k2) ^ p(0) == p(k1^k2)``.
4. Exact linear superpoly extraction ``p_I(k) = c0 ^ XOR_{j in S} k_j`` and
   independent fresh-key verification.

Boundary: this evaluates reduced-round initialization clocks (e.g., 100-500
clocks on Trivium, 40-120 clocks on Grain-128/Grain-128AEAD), NOT full-round
key recovery.
"""

from __future__ import annotations

import random
import time
from typing import Any, Dict, List, Optional, Sequence


def trivium_output_bit(key_bits: Sequence[int], iv_bits: Sequence[int], rounds: int) -> int:
    """First output bit after ``rounds`` initialization clocks (full = 1152)."""
    s = [0] * 288
    for i in range(80):
        s[i] = key_bits[i] & 1
        s[93 + i] = iv_bits[i] & 1
    s[285] = s[286] = s[287] = 1
    out = 0
    for _ in range(rounds + 1):
        t1 = s[65] ^ s[92]
        t2 = s[161] ^ s[176]
        t3 = s[242] ^ s[287]
        out = t1 ^ t2 ^ t3
        t1 ^= (s[90] & s[91]) ^ s[170]
        t2 ^= (s[174] & s[175]) ^ s[263]
        t3 ^= (s[285] & s[286]) ^ s[68]
        s[1:93] = s[0:92]
        s[0] = t3
        s[94:177] = s[93:176]
        s[93] = t1
        s[178:288] = s[177:287]
        s[177] = t2
    return out & 1


def grain128_output_bit(key_bits: Sequence[int], iv_bits: Sequence[int], rounds: int) -> int:
    """First keystream bit after ``rounds`` initialization clocks (full = 256)."""
    lfsr = [iv_bits[i] & 1 for i in range(96)] + [1] * 32
    nfsr = [key_bits[i] & 1 for i in range(128)]
    for step in range(rounds + 1):
        h = (
            (nfsr[12] & lfsr[8])
            ^ (lfsr[13] & lfsr[20])
            ^ (nfsr[95] & lfsr[42])
            ^ (lfsr[60] & lfsr[79])
            ^ (nfsr[12] & nfsr[95] & lfsr[95])
        )
        z = (
            h ^ lfsr[93]
            ^ nfsr[2] ^ nfsr[15] ^ nfsr[36] ^ nfsr[45]
            ^ nfsr[64] ^ nfsr[73] ^ nfsr[89]
        ) & 1
        if step == rounds:
            return z
        lfsr_fb = lfsr[96] ^ lfsr[81] ^ lfsr[70] ^ lfsr[38] ^ lfsr[7] ^ lfsr[0]
        nfsr_fb = (
            lfsr[0] ^ nfsr[96] ^ nfsr[91] ^ nfsr[56] ^ nfsr[26] ^ nfsr[0]
            ^ (nfsr[84] & nfsr[68])
            ^ (nfsr[67] & nfsr[3])
            ^ (nfsr[65] & nfsr[61])
            ^ (nfsr[59] & nfsr[27])
            ^ (nfsr[48] & nfsr[40])
            ^ (nfsr[18] & nfsr[17])
            ^ (nfsr[13] & nfsr[11])
        )
        lfsr = lfsr[1:] + [(lfsr_fb ^ z) & 1]
        nfsr = nfsr[1:] + [(nfsr_fb ^ z) & 1]
    return 0


def grain128aead_output_bit(key_bits: Sequence[int], iv_bits: Sequence[int], rounds: int) -> int:
    """First pre-output bit after ``rounds`` INIT clocks (full INIT = 320)."""
    lfsr = [iv_bits[i] & 1 for i in range(96)] + [1] * 31 + [0]
    nfsr = [key_bits[i] & 1 for i in range(128)]
    for step in range(rounds + 1):
        h = (
            (nfsr[12] & lfsr[8])
            ^ (lfsr[13] & lfsr[20])
            ^ (nfsr[95] & lfsr[42])
            ^ (lfsr[60] & lfsr[79])
            ^ (nfsr[12] & nfsr[95] & lfsr[94])
        )
        y = (
            h ^ lfsr[93]
            ^ nfsr[2] ^ nfsr[15] ^ nfsr[36] ^ nfsr[45]
            ^ nfsr[64] ^ nfsr[73] ^ nfsr[89]
        ) & 1
        if step == rounds:
            return y
        lfsr_fb = lfsr[96] ^ lfsr[81] ^ lfsr[70] ^ lfsr[38] ^ lfsr[7] ^ lfsr[0]
        nfsr_fb = (
            nfsr[96] ^ nfsr[91] ^ nfsr[56] ^ nfsr[26] ^ nfsr[0]
            ^ (nfsr[84] & nfsr[68])
            ^ (nfsr[67] & nfsr[3])
            ^ (nfsr[65] & nfsr[61])
            ^ (nfsr[59] & nfsr[27])
            ^ (nfsr[48] & nfsr[40])
            ^ (nfsr[18] & nfsr[17])
            ^ (nfsr[13] & nfsr[11])
            ^ (nfsr[82] & nfsr[78] & nfsr[70])
            ^ (nfsr[25] & nfsr[24] & nfsr[22])
            ^ (nfsr[95] & nfsr[93] & nfsr[92] & nfsr[88])
        )
        lfsr_out = lfsr[0]
        lfsr = lfsr[1:] + [(lfsr_fb ^ y) & 1]
        nfsr = nfsr[1:] + [(nfsr_fb ^ lfsr_out ^ y) & 1]
    return 0


CIPHER_SPECS = {
    "trivium": {"fn": trivium_output_bit, "key_bits": 80, "iv_bits": 80, "full_rounds": 1152},
    "grain-128": {"fn": grain128_output_bit, "key_bits": 128, "iv_bits": 96, "full_rounds": 256},
    "grain-128aead": {"fn": grain128aead_output_bit, "key_bits": 128, "iv_bits": 96, "full_rounds": 320},
}


def cube_sum(cipher: str, key_bits: Sequence[int], cube_indices: Sequence[int],
             rounds: int, base_iv: Optional[Sequence[int]] = None) -> int:
    """Compute exact cube sum ``XOR_{v in {0,1}^|I|} f(key, iv(v))``."""
    spec = CIPHER_SPECS[cipher.lower()]
    fn = spec["fn"]
    iv_len = spec["iv_bits"]
    iv = list(base_iv) if base_iv is not None else [0] * iv_len
    idxs = [int(i) for i in cube_indices]
    if len(idxs) > 14:
        raise ValueError("cube size capped at 14 (16384 evals) for bounded execution")
    acc = 0
    for mask in range(1 << len(idxs)):
        for pos, bit_idx in enumerate(idxs):
            iv[bit_idx] = (mask >> pos) & 1
        acc ^= fn(key_bits, iv, rounds)
    return acc & 1


def analyze_cube(cipher: str, cube_indices: Sequence[int], rounds: int, *,
                 blr_trials: int = 24, verify_keys: int = 16,
                 seed: int = 42) -> Dict[str, Any]:
    """Run BLR linearity test, recover linear superpoly, and verify on fresh keys."""
    slug = cipher.lower()
    if slug not in CIPHER_SPECS:
        raise ValueError(f"stream_cube supports {sorted(CIPHER_SPECS)}, not {cipher!r}")
    spec = CIPHER_SPECS[slug]
    t0 = time.time()
    rng = random.Random(seed)
    klen = spec["key_bits"]
    zero_key = [0] * klen
    p0 = cube_sum(slug, zero_key, cube_indices, rounds)

    blr_pass = True
    non_constant = False
    for _ in range(max(4, int(blr_trials))):
        k1 = [rng.randint(0, 1) for _ in range(klen)]
        k2 = [rng.randint(0, 1) for _ in range(klen)]
        k12 = [a ^ b for a, b in zip(k1, k2)]
        p1 = cube_sum(slug, k1, cube_indices, rounds)
        p2 = cube_sum(slug, k2, cube_indices, rounds)
        p12 = cube_sum(slug, k12, cube_indices, rounds)
        if p1 != p0 or p2 != p0:
            non_constant = True
        if (p1 ^ p2 ^ p0) != p12:
            blr_pass = False
            break

    kind = "nonlinear"
    linear_vars: List[int] = []
    fresh_verified = False
    fresh_matches = 0
    if blr_pass:
        if not non_constant:
            kind = "constant_zero" if p0 == 0 else "constant_one"
            fresh_matches = verify_keys
            fresh_verified = all(
                cube_sum(slug, [rng.randint(0, 1) for _ in range(klen)], cube_indices, rounds) == p0
                for _ in range(verify_keys)
            )
        else:
            kind = "linear_superpoly"
            for j in range(klen):
                unit = [0] * klen
                unit[j] = 1
                if (cube_sum(slug, unit, cube_indices, rounds) ^ p0) == 1:
                    linear_vars.append(j)
            matches = 0
            for _ in range(max(4, int(verify_keys))):
                k = [rng.randint(0, 1) for _ in range(klen)]
                pred = p0
                for j in linear_vars:
                    pred ^= k[j]
                actual = cube_sum(slug, k, cube_indices, rounds)
                if pred == actual:
                    matches += 1
            fresh_matches = matches
            fresh_verified = (matches == max(4, int(verify_keys))) and len(linear_vars) > 0

    superpoly_expr = (
        ("1 ^ " if p0 else "") + " ^ ".join(f"k[{j}]" for j in linear_vars)
        if linear_vars
        else str(p0)
    )
    return {
        "cipher": slug,
        "method": "cube",
        "rounds": int(rounds),
        "full_rounds": spec["full_rounds"],
        "cube_indices": [int(i) for i in cube_indices],
        "cube_size": len(cube_indices),
        "kind": kind,
        "blr_linear": blr_pass,
        "constant_term": p0,
        "linear_key_bits": linear_vars,
        "superpoly": superpoly_expr,
        "fresh_key_matches": f"{fresh_matches}/{verify_keys}",
        "verified": bool(fresh_verified),
        "elapsed_seconds": round(time.time() - t0, 4),
    }


def search_cube(cipher: str, rounds: int, *, cube_size: int = 3,
                max_cubes: int = 40, blr_trials: int = 16,
                verify_keys: int = 12, seed: int = 42) -> Dict[str, Any]:
    """Search for linear or constant-zero (balanced) cubes on reduced-round stream ciphers."""
    slug = cipher.lower()
    if slug not in CIPHER_SPECS:
        raise ValueError(f"stream_cube supports {sorted(CIPHER_SPECS)}, not {cipher!r}")
    spec = CIPHER_SPECS[slug]
    t0 = time.time()
    rng = random.Random(seed)
    iv_len = spec["iv_bits"]
    csize = max(1, min(int(cube_size), 10))

    linear_hits: List[Dict[str, Any]] = []
    constant_hits: List[Dict[str, Any]] = []
    tested = 0
    seen: set = set()
    # Start with structured low-index cubes then random cubes.
    candidates: List[tuple[int, ...]] = [tuple(range(csize))]
    for offset in range(1, min(iv_len - csize + 1, 10)):
        candidates.append(tuple(range(offset, offset + csize)))
    while len(candidates) < max_cubes:
        cand = tuple(sorted(rng.sample(range(iv_len), csize)))
        if cand not in seen:
            seen.add(cand)
            candidates.append(cand)

    for cand in candidates[:max_cubes]:
        tested += 1
        res = analyze_cube(
            slug, cand, rounds, blr_trials=blr_trials, verify_keys=verify_keys, seed=seed + tested
        )
        if res["kind"] == "linear_superpoly" and res["verified"]:
            linear_hits.append(res)
            if len(linear_hits) >= 2:
                break
        elif res["kind"] in ("constant_zero", "constant_one") and res["verified"]:
            constant_hits.append(res)

    best = linear_hits[0] if linear_hits else (constant_hits[0] if constant_hits else None)
    return {
        "cipher": slug,
        "method": "cube",
        "rounds": int(rounds),
        "full_rounds": spec["full_rounds"],
        "cube_size": csize,
        "tested_cubes": tested,
        "linear_superpolys_found": len(linear_hits),
        "constant_cubes_found": len(constant_hits),
        "best": best,
        "verified": bool(best and best.get("verified")),
        "elapsed_seconds": round(time.time() - t0, 4),
    }
