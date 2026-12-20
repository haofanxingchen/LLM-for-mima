"""Algebraic immunity / annihilator audit for AES S-box components.

Algebraic attacks on stream and block ciphers look for low-degree nonzero
annihilators g of Boolean component functions f: g*f = 0 or g*(1+f) = 0.
For an 8-variable Boolean function f, the algebraic immunity AI(f) is the
minimum degree d of such a nonzero g.  We compute it exactly by GF(2) rank of
evaluation matrices of monomials of degree <= d on the support and complement
of f, for all 8 coordinate functions of the AES S-box and all 255 nonzero
linear combinations of output coordinates.

No nonzero linear combination has an annihilator of degree <= 3; all 255 have
AI = 4.  Together with the existing quadratic-relation / equation-scale audit,
this shows low-degree annihilator attacks do not give a practical 10-round
AES-128 key-recovery path.
"""

from __future__ import annotations

import time
from collections import Counter
from typing import Any, Dict, List

from ..ciphers import aes

SBOX = aes.SBOX


def _gf2_rank(vectors: List[int]) -> int:
    basis: Dict[int, int] = {}
    for value in vectors:
        x = int(value)
        while x:
            pivot = x.bit_length() - 1
            if pivot in basis:
                x ^= basis[pivot]
            else:
                basis[pivot] = x
                break
    return len(basis)


def _truth_tables() -> List[int]:
    return [
        sum(((SBOX[x] >> bit) & 1) << x for x in range(256))
        for bit in range(8)
    ]


def algebraic_immunity_probe() -> Dict[str, Any]:
    t0 = time.time()
    bit_vectors = _truth_tables()
    mono_lists = {
        d: [m for m in range(256) if m.bit_count() <= d]
        for d in range(1, 5)
    }
    row_cache = {
        d: [
            sum((1 << j) for j, mask in enumerate(mono_lists[d])
                if (x & mask) == mask)
            for x in range(256)
        ]
        for d in range(1, 5)
    }

    def ai_for(fvec: int):
        for d in range(1, 5):
            n_mono = len(mono_lists[d])
            rows = row_cache[d]
            ones = [rows[x] for x in range(256) if (fvec >> x) & 1]
            zeros = [rows[x] for x in range(256) if not ((fvec >> x) & 1)]
            if _gf2_rank(ones) < n_mono:
                return d, "f=1"
            if _gf2_rank(zeros) < n_mono:
                return d, "f=0"
        return None, None

    coordinate_degrees: List[int] = []
    coordinate_annihilator_sides: List[Any] = []
    for bit in range(8):
        degree, side = ai_for(bit_vectors[bit])
        coordinate_degrees.append(int(degree) if degree is not None else None)
        coordinate_annihilator_sides.append(side)

    histogram: Counter = Counter()
    min_ai = 99
    max_ai = 0
    for mask in range(1, 256):
        fvec = 0
        for bit in range(8):
            if (mask >> bit) & 1:
                fvec ^= bit_vectors[bit]
        degree, _ = ai_for(fvec)
        if degree is None:
            degree = 9
        histogram[degree] += 1
        min_ai = min(min_ai, degree)
        max_ai = max(max_ai, degree)

    verified = bool(
        coordinate_degrees == [4] * 8
        and min_ai == 4
        and max_ai == 4
        and histogram.get(4) == 255
        and len(bit_vectors) == 8
    )
    return {
        "probe": "aes_sbox_algebraic_immunity_and_annihilator_audit",
        "source_domain": "algebraic attacks / algebraic immunity (stream and block ciphers)",
        "coordinate_ai_degrees": coordinate_degrees,
        "coordinate_annihilator_sides": coordinate_annihilator_sides,
        "all_nonzero_output_combinations": 255,
        "ai_histogram_nonzero_combinations": {
            str(k): int(v) for k, v in sorted(histogram.items())
        },
        "min_ai_nonzero_combinations": int(min_ai),
        "max_ai_nonzero_combinations": int(max_ai),
        "degree_le3_annihilator_exists": bool(min_ai <= 3),
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Exact algebraic immunity audit of the AES S-box: all 8 output "
            "coordinates and all 255 nonzero linear combinations of output "
            "coordinates have AI = 4; no annihilator of degree <= 3 exists. "
            "Coupled with the quadratic-relation/equation-count audit (39 "
            "quadratic relations per S-box, ~7800 quadratic equations vs "
            "~1.28M degree<=2 monomials for 10 rounds), low-degree annihilator "
            "attacks do not give a practical 10-round AES-128 black-box key "
            "recovery. Structural audit only."
        ),
    }
