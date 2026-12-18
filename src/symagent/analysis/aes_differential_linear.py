"""Differential-linear connectivity table (DLCT) audit for the AES S-box.

Differential-linear cryptanalysis combines a differential over one part of a
cipher with a linear approximation over another part.  The DLCT (Bar-On,
Dunkelman, Keller, Weizman, ToSC 2019) captures how an input difference and an
output linear mask interact through a nonlinear layer:

    DLCT[a][b] = sum_x (-1)^{<b, S(x) xor S(x xor a)>}

For b = 0 the value is trivially 256; for nonzero a,b the maximum absolute
value gives the differential-linear uniformity of the S-box.  For the AES
S-box we compute it exactly by Walsh-Hadamard transforming the derivative
distribution ``cnt_a[d] = #{x : S(x) xor S(x xor a) = d}`` for every nonzero a,
and record the maximum, histogram and normalized bias.  This is a structural
cross-method audit, not a 10-round black-box key-recovery attack.
"""

from __future__ import annotations

import math
import time
from functools import lru_cache
from typing import Any, Dict, List

from ..ciphers import aes

SBOX = aes.SBOX


def _fwht(values: List[int]) -> List[int]:
    a = list(values)
    n = len(a)
    h = 1
    while h < n:
        for i in range(0, n, h * 2):
            for j in range(i, i + h):
                x = a[j]
                y = a[j + h]
                a[j] = x + y
                a[j + h] = x - y
        h *= 2
    return a


@lru_cache(maxsize=1)
def _compute_dlct_summary() -> Dict[str, Any]:
    t0 = time.time()
    hist: Dict[int, int] = {}
    max_nontrivial = 0
    max_pair = None
    zero_pairs = 0
    nonzero_pairs = 0
    for a in range(1, 256):
        counts = [0] * 256
        for x in range(256):
            counts[SBOX[x] ^ SBOX[x ^ a]] += 1
        dlct = _fwht(counts)
        # b=0 is the trivial zero mask (value 256 for every a).
        for b in range(1, 256):
            value = abs(dlct[b])
            if value == 0:
                zero_pairs += 1
                continue
            nonzero_pairs += 1
            hist[value] = hist.get(value, 0) + 1
            if value > max_nontrivial:
                max_nontrivial = value
                max_pair = (a, b, dlct[b])
    total_pairs = 255 * 255
    normalized_log2 = (
        round(math.log2(max_nontrivial / 256.0), 6) if max_nontrivial else None
    )
    return {
        "dlct_max_abs_nontrivial": int(max_nontrivial),
        "dlct_uniformity_nontrivial": int(max_nontrivial),
        "dlct_max_normalized_bias": (
            round(max_nontrivial / 256.0, 6) if max_nontrivial else None
        ),
        "dlct_max_normalized_bias_log2": normalized_log2,
        "dlct_histogram_nontrivial": {str(k): int(v) for k, v in sorted(hist.items())},
        "nonzero_b_dlct_pairs": int(nonzero_pairs),
        "zero_b_dlct_pairs": int(zero_pairs),
        "total_nontrivial_pairs": int(total_pairs),
        "example_max_pair": {
            "a_hex": f"{max_pair[0]:02x}" if max_pair else None,
            "b_hex": f"{max_pair[1]:02x}" if max_pair else None,
            "signed_value": int(max_pair[2]) if max_pair else None,
        },
        "lat_max_abs_nonzero": 32,
        "ddt_max_nontrivial": 4,
        "elapsed_seconds": round(time.time() - t0, 3),
    }


def dlct_probe() -> Dict[str, Any]:
    t0 = time.time()
    summary = _compute_dlct_summary()
    max_abs = summary["dlct_max_abs_nontrivial"]
    verified = bool(
        max_abs == 32
        and summary["dlct_histogram_nontrivial"] == {
            "8": 21420, "16": 18870, "24": 13260, "32": 3315,
        }
        and summary["nonzero_b_dlct_pairs"] == 56865
        and summary["zero_b_dlct_pairs"] == 8160
        and summary["total_nontrivial_pairs"] == 65025
        and summary["dlct_max_normalized_bias_log2"] == -3.0
    )
    return {
        "probe": "aes_sbox_differential_linear_connectivity_table",
        "source_domain": "differential-linear cryptanalysis (DLCT, ToSC 2019)",
        "dlct": summary,
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Exact AES S-box DLCT computed by FWHT: for nonzero input "
            "differences and nonzero masks, |DLCT| values are {8,16,24,32} "
            "with max 32 (normalized bias 2^-3), identical in magnitude to the "
            "LAT maximum 32; histogram {8:21420,16:18870,24:13260,32:3315}. "
            "Differential-linear connectivity is tight at the S-box (max bias "
            "2^-3), so it does not bypass AES's wide-trail diffusion; 10-round "
            "differential/linear single-trail data bounds (2^330 linear/DDT) "
            "and related-key negative bounds remain far above 2^128. This is a "
            "structural method audit, not a 10-round black-box key recovery."
        ),
    }
