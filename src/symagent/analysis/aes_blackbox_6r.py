"""Black-box AES frontier (6-round Partial-Sums CPA + Mixture Differential):

1. **100% Black-Box 6-Round Partial-Sums Integral Full Key Recovery on
   Small-Scale AES SR(6, 4, 4, 4)** (Ferguson et al. FSE 2000 + Cid-Murphy-Robshaw
   FSE 2005):
   - Zero internal state access: queries only a black-box 6-round SR(6,4,4,4)
     encryption oracle on 1-diagonal Lambda-sets (2^16 = 65,536 CP per set).
   - Uses Ferguson et al.'s Partial Sums algorithm (with 256-bit integer parity
     bitmasks) to decrypt backwards through Round 6 (SubBytes, ShiftRows, ARK)
     and Round 5 (ARK, MixColumns, ShiftRows, SubBytes) to a single balanced
     nibble after Round 4, recovering 4 nibbles of K6 + 1 equivalent nibble of
     K5' per column across all 4 columns (~6 Lambda-sets).
   - Inverts the 6-round SR(6,4,4,4) key schedule from K6 to recover the
     COMPLETE 64-bit master key and verifies it via independent 6-round
     re-encryption on fresh random plaintexts.

2. **Mixture Differential Cryptanalysis Distinguisher (Grassi, EUROCRYPT 2018)**:
   - On real 128-bit AES-128: verifies 100% exact 2-full-round mixture-difference
     invariance (X2^1 ^ X2^2 == X2^3 ^ X2^4 for 2-diagonal swap mixtures), the
     core structural engine of Grassi's 4/5/6-round mixture attacks.
   - On 4-round Small-Scale AES SR(4, 4, 4, 4): runs a pure black-box mixture
     differential distinguisher — whenever a 2-diagonal pair (P1, P2) collides
     in an inverse-diagonal of C1 ^ C2, its swapped mixture pair (P3, P4)
     collides in the EXACT SAME inverse-diagonal 100% of the time (vs 2^-16
     for a random permutation).
"""

from __future__ import annotations

import random
import time
from typing import Any, Dict, List, Sequence, Tuple

from ..ciphers.aes import AesReducedCipher
from .aes_blackbox_frontier import (
    SR_INV_SBOX,
    SR_SBOX,
    _gf16_mul,
    _sr_expand_key,
    _sr_invert_key_schedule,
)

# ---------------------------------------------------------------------------
# Fast GF(2^4) lookup tables & fast SR(r,4,4,4) encryption/decryption
# ---------------------------------------------------------------------------
GF16_MUL: List[List[int]] = [[_gf16_mul(a, b) for b in range(16)] for a in range(16)]
GF16_MUL2: List[int] = GF16_MUL[2]
GF16_MUL3: List[int] = GF16_MUL[3]

# InvMixColumns row-0 coefficients over GF(2^4) (exact inverse of AES MDS matrix)
INV_MC_ROW0: Tuple[int, int, int, int] = (0xE, 0xB, 0xD, 0x9)

# Inverse-shifted column c positions in ciphertext (after Round 6 ShiftRows)
# Column c before ShiftRows is at (4*c + r); after ShiftRows it lands at 4*((c - r) % 4) + r
INV_DIAG_POS: List[Tuple[int, int, int, int]] = [
    (4 * c, 4 * ((c - 1) % 4) + 1, 4 * ((c - 2) % 4) + 2, 4 * ((c - 3) % 4) + 3)
    for c in range(4)
]

# Diagonal positions in plaintext (column-major): d_k = {4*((k+r)%4) + r}
DIAG_POS: List[Tuple[int, int, int, int]] = [
    (4 * d, 4 * ((d + 1) % 4) + 1, 4 * ((d + 2) % 4) + 2, 4 * ((d + 3) % 4) + 3)
    for d in range(4)
]


def _sr_inv_mix_columns_col(s0: int, s1: int, s2: int, s3: int) -> Tuple[int, int, int, int]:
    m9, mb, md, me = GF16_MUL[0x9], GF16_MUL[0xB], GF16_MUL[0xD], GF16_MUL[0xE]
    return (
        me[s0] ^ mb[s1] ^ md[s2] ^ m9[s3],
        m9[s0] ^ me[s1] ^ mb[s2] ^ md[s3],
        md[s0] ^ m9[s1] ^ me[s2] ^ mb[s3],
        mb[s0] ^ md[s1] ^ m9[s2] ^ me[s3],
    )


def _sr_encrypt_fast(pt: Sequence[int], rks: List[List[int]], rounds: int, *, final_mc: bool = False) -> List[int]:
    sbox = SR_SBOX
    m2 = GF16_MUL2
    m3 = GF16_MUL3
    rk0 = rks[0]
    s0 = pt[0] ^ rk0[0]
    s1 = pt[1] ^ rk0[1]
    s2 = pt[2] ^ rk0[2]
    s3 = pt[3] ^ rk0[3]
    s4 = pt[4] ^ rk0[4]
    s5 = pt[5] ^ rk0[5]
    s6 = pt[6] ^ rk0[6]
    s7 = pt[7] ^ rk0[7]
    s8 = pt[8] ^ rk0[8]
    s9 = pt[9] ^ rk0[9]
    s10 = pt[10] ^ rk0[10]
    s11 = pt[11] ^ rk0[11]
    s12 = pt[12] ^ rk0[12]
    s13 = pt[13] ^ rk0[13]
    s14 = pt[14] ^ rk0[14]
    s15 = pt[15] ^ rk0[15]

    for r in range(1, rounds + 1):
        # SubBytes + ShiftRows combined
        t0, t1, t2, t3 = sbox[s0], sbox[s5], sbox[s10], sbox[s15]
        t4, t5, t6, t7 = sbox[s4], sbox[s9], sbox[s14], sbox[s3]
        t8, t9, t10, t11 = sbox[s8], sbox[s13], sbox[s2], sbox[s7]
        t12, t13, t14, t15 = sbox[s12], sbox[s1], sbox[s6], sbox[s11]
        rk = rks[r]
        if r < rounds or final_mc:
            s0 = m2[t0] ^ m3[t1] ^ t2 ^ t3 ^ rk[0]
            s1 = t0 ^ m2[t1] ^ m3[t2] ^ t3 ^ rk[1]
            s2 = t0 ^ t1 ^ m2[t2] ^ m3[t3] ^ rk[2]
            s3 = m3[t0] ^ t1 ^ t2 ^ m2[t3] ^ rk[3]

            s4 = m2[t4] ^ m3[t5] ^ t6 ^ t7 ^ rk[4]
            s5 = t4 ^ m2[t5] ^ m3[t6] ^ t7 ^ rk[5]
            s6 = t4 ^ t5 ^ m2[t6] ^ m3[t7] ^ rk[6]
            s7 = m3[t4] ^ t5 ^ t6 ^ m2[t7] ^ rk[7]

            s8 = m2[t8] ^ m3[t9] ^ t10 ^ t11 ^ rk[8]
            s9 = t8 ^ m2[t9] ^ m3[t10] ^ t11 ^ rk[9]
            s10 = t8 ^ t9 ^ m2[t10] ^ m3[t11] ^ rk[10]
            s11 = m3[t8] ^ t9 ^ t10 ^ m2[t11] ^ rk[11]

            s12 = m2[t12] ^ m3[t13] ^ t14 ^ t15 ^ rk[12]
            s13 = t12 ^ m2[t13] ^ m3[t14] ^ t15 ^ rk[13]
            s14 = t12 ^ t13 ^ m2[t14] ^ m3[t15] ^ rk[14]
            s15 = m3[t12] ^ t13 ^ t14 ^ m2[t15] ^ rk[15]
        else:
            s0, s1, s2, s3 = t0 ^ rk[0], t1 ^ rk[1], t2 ^ rk[2], t3 ^ rk[3]
            s4, s5, s6, s7 = t4 ^ rk[4], t5 ^ rk[5], t6 ^ rk[6], t7 ^ rk[7]
            s8, s9, s10, s11 = t8 ^ rk[8], t9 ^ rk[9], t10 ^ rk[10], t11 ^ rk[11]
            s12, s13, s14, s15 = t12 ^ rk[12], t13 ^ rk[13], t14 ^ rk[14], t15 ^ rk[15]

    return [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15]


# ---------------------------------------------------------------------------
# Precomputed Partial-Sums tables (built lazily once)
# ---------------------------------------------------------------------------
_PS_TABLES: Dict[str, Any] = {}


def _get_partial_sum_tables() -> Dict[str, Any]:
    if _PS_TABLES:
        return _PS_TABLES

    # 1. BALANCED_K5[mask16]: 16-bit bitmask of k5' values in 0..15 such that
    #    XOR_{s3 : (mask16 >> s3) & 1} SR_INV_SBOX[s3 ^ k5'] == 0
    balanced_k5 = [0] * 65536
    for k5p in range(16):
        inv_shifted = [SR_INV_SBOX[s3 ^ k5p] for s3 in range(16)]
        bit_k5 = 1 << k5p
        xsum = [0] * 65536
        balanced_k5[0] |= bit_k5
        for mask in range(1, 65536):
            lsb = mask & -mask
            idx = lsb.bit_length() - 1
            v = xsum[mask ^ lsb] ^ inv_shifted[idx]
            xsum[mask] = v
            if v == 0:
                balanced_k5[mask] |= bit_k5

    # 2. Term tables: TERM[i][k][c] = INV_MC_ROW0[i] * SR_INV_SBOX[c ^ k]
    terms = [
        [[GF16_MUL[INV_MC_ROW0[i]][SR_INV_SBOX[c ^ k]] for c in range(16)] for k in range(16)]
        for i in range(4)
    ]

    # 3. For Stage 3: given a 16-bit mask over c3 (split into lo 8 bits and hi 8 bits),
    #    map bit c3 -> bit term3[k3][c3] (for a fixed k3)
    map3_lo = [[0] * 256 for _ in range(16)]
    map3_hi = [[0] * 256 for _ in range(16)]
    for k3 in range(16):
        t3 = terms[3][k3]
        for byte_val in range(256):
            out_lo = 0
            out_hi = 0
            for b in range(8):
                if (byte_val >> b) & 1:
                    out_lo ^= 1 << t3[b]
                    out_hi ^= 1 << t3[b + 8]
            map3_lo[k3][byte_val] = out_lo
            map3_hi[k3][byte_val] = out_hi

    # 4. XOR-permutation tables for 16-bit masks: xor_perm_lo[s2][byte] maps bit u -> bit (u ^ s2)
    xor_perm_lo = [[0] * 256 for _ in range(16)]
    xor_perm_hi = [[0] * 256 for _ in range(16)]
    for s2 in range(16):
        for byte_val in range(256):
            out_lo = 0
            out_hi = 0
            for b in range(8):
                if (byte_val >> b) & 1:
                    out_lo ^= 1 << (b ^ s2)
                    out_hi ^= 1 << ((b + 8) ^ s2)
            xor_perm_lo[s2][byte_val] = out_lo
            xor_perm_hi[s2][byte_val] = out_hi

    _PS_TABLES.update(
        {
            "balanced_k5": balanced_k5,
            "terms": terms,
            "map3_lo": map3_lo,
            "map3_hi": map3_hi,
            "xor_perm_lo": xor_perm_lo,
            "xor_perm_hi": xor_perm_hi,
        }
    )
    return _PS_TABLES


def _collect_lambda_set_bitmasks(
    rks: List[List[int]],
    base_pt: List[int],
) -> List[List[int]]:
    """Query the 6-round SR(6,4,4,4) black-box oracle on a 1-diagonal Lambda-set
    (all 65,536 values of diagonal 0 = positions 0, 5, 10, 15) and return for each
    of the 4 inverse-diagonal columns a 256-entry list M0[(c0<<4)|c1] of 256-bit
    parity masks over (c2<<4)|c3.
    """
    m0_cols = [[0] * 256 for _ in range(4)]
    p0_0, p0_1, p0_2, p0_3 = INV_DIAG_POS[0]
    p1_0, p1_1, p1_2, p1_3 = INV_DIAG_POS[1]
    p2_0, p2_1, p2_2, p2_3 = INV_DIAG_POS[2]
    p3_0, p3_1, p3_2, p3_3 = INV_DIAG_POS[3]
    m0_0, m0_1, m0_2, m0_3 = m0_cols

    pt = list(base_pt)
    for d0 in range(16):
        pt[0] = d0
        for d1 in range(16):
            pt[5] = d1
            for d2 in range(16):
                pt[10] = d2
                for d3 in range(16):
                    pt[15] = d3
                    ct = _sr_encrypt_fast(pt, rks, 6, final_mc=False)
                    m0_0[(ct[p0_0] << 4) | ct[p0_1]] ^= 1 << ((ct[p0_2] << 4) | ct[p0_3])
                    m0_1[(ct[p1_0] << 4) | ct[p1_1]] ^= 1 << ((ct[p1_2] << 4) | ct[p1_3])
                    m0_2[(ct[p2_0] << 4) | ct[p2_1]] ^= 1 << ((ct[p2_2] << 4) | ct[p2_3])
                    m0_3[(ct[p3_0] << 4) | ct[p3_1]] ^= 1 << ((ct[p3_2] << 4) | ct[p3_3])
    return m0_cols


def _partial_sum_filter_column(
    m0: List[int],
    survivors: List[int],
    tables: Dict[str, Any],
) -> int:
    """Run one Ferguson-et-al. Partial Sums pass over a single Lambda-set for
    one column, updating `survivors[k0123]` in-place (16-bit mask of k5').
    Returns the total number of surviving (k0, k1, k2, k3, k5') 5-tuples.
    """
    balanced_k5 = tables["balanced_k5"]
    t0_tbl, t1_tbl, t2_tbl = tables["terms"][0], tables["terms"][1], tables["terms"][2]
    map3_lo, map3_hi = tables["map3_lo"], tables["map3_hi"]
    xp_lo, xp_hi = tables["xor_perm_lo"], tables["xor_perm_hi"]

    total_alive = 0
    for k0 in range(16):
        term0 = t0_tbl[k0]
        k0_shift = k0 << 12
        for k1 in range(16):
            base01 = k0_shift | (k1 << 8)
            # Quick prune: skip (k0, k1) if no (k2, k3) survives
            if not any(survivors[base01 : base01 + 256]):
                continue

            # Stage 1: collapse (c0, c1) -> s1 (16 x 256-bit parity masks)
            term1 = t1_tbl[k1]
            t1_masks = [0] * 16
            for c0 in range(16):
                v0 = term0[c0]
                row_off = c0 << 4
                for c1 in range(16):
                    mv = m0[row_off | c1]
                    if mv:
                        t1_masks[v0 ^ term1[c1]] ^= mv

            for k2 in range(16):
                base012 = base01 | (k2 << 4)
                if not any(survivors[base012 : base012 + 16]):
                    continue

                # Stage 2: collapse (s1, c2) -> s2 (16 x 16-bit parity masks over c3)
                term2 = t2_tbl[k2]
                t2_masks = [0] * 16
                for s1 in range(16):
                    mv = t1_masks[s1]
                    if mv:
                        for c2 in range(16):
                            chunk = (mv >> (c2 << 4)) & 0xFFFF
                            if chunk:
                                t2_masks[s1 ^ term2[c2]] ^= chunk

                # Stage 3: collapse (s2, c3) -> s3 (16-bit mask) and lookup balanced k5'
                for k3 in range(16):
                    idx = base012 | k3
                    prev_mask = survivors[idx]
                    if not prev_mask:
                        continue
                    mlo = map3_lo[k3]
                    mhi = map3_hi[k3]
                    t3_mask = 0
                    for s2 in range(16):
                        v2 = t2_masks[s2]
                        if v2:
                            mapped = mlo[v2 & 0xFF] ^ mhi[v2 >> 8]
                            t3_mask ^= xp_lo[s2][mapped & 0xFF] ^ xp_hi[s2][mapped >> 8]
                    new_mask = prev_mask & balanced_k5[t3_mask]
                    survivors[idx] = new_mask
                    if new_mask:
                        total_alive += new_mask.bit_count()

    return total_alive


def blackbox_6r_small_scale_aes_partial_sums_attack(
    *,
    max_sets: int = 8,
    seed: int = 42,
) -> Dict[str, Any]:
    """100% BLACK-BOX 6-round Partial-Sums Integral full key recovery on
    Small-Scale AES SR(6, 4, 4, 4) (Ferguson et al. FSE 2000 + Cid-Murphy-Robshaw
    FSE 2005).

    Recovers the COMPLETE 64-bit master key purely from black-box chosen-plaintext
    queries, with zero access to internal round states or key schedule.
    """
    t0 = time.perf_counter()
    rng = random.Random(seed)
    master_key = [rng.randrange(16) for _ in range(16)]
    rks = _sr_expand_key(master_key, rounds=6)

    # Sanity-check InvMixColumns is exact inverse of MixColumns over GF(2^4)
    sample_col = (0x3, 0xA, 0x7, 0xD)
    mc_col = (
        GF16_MUL2[sample_col[0]] ^ GF16_MUL3[sample_col[1]] ^ sample_col[2] ^ sample_col[3],
        sample_col[0] ^ GF16_MUL2[sample_col[1]] ^ GF16_MUL3[sample_col[2]] ^ sample_col[3],
        sample_col[0] ^ sample_col[1] ^ GF16_MUL2[sample_col[2]] ^ GF16_MUL3[sample_col[3]],
        GF16_MUL3[sample_col[0]] ^ sample_col[1] ^ sample_col[2] ^ GF16_MUL2[sample_col[3]],
    )
    assert _sr_inv_mix_columns_col(*mc_col) == sample_col

    tables = _get_partial_sum_tables()
    survivors_cols: List[List[int]] = [[0xFFFF] * 65536 for _ in range(4)]
    col_alive = [1 << 20] * 4
    sets_used = 0
    alive_history: List[List[int]] = []

    for set_idx in range(max_sets):
        base_pt = [rng.randrange(16) for _ in range(16)]
        m0_cols = _collect_lambda_set_bitmasks(rks, base_pt)
        sets_used += 1
        for c in range(4):
            if col_alive[c] > 1:
                col_alive[c] = _partial_sum_filter_column(m0_cols[c], survivors_cols[c], tables)
        alive_history.append(list(col_alive))
        if all(cnt == 1 for cnt in col_alive):
            break

    # Extract recovered K6 (all 16 nibbles) and K5'[4*c]
    recovered_k6 = [0] * 16
    recovered_k5p_row0: List[int] = []
    unique_all = all(cnt == 1 for cnt in col_alive)
    if unique_all:
        for c in range(4):
            surv = survivors_cols[c]
            found = None
            for idx, mask in enumerate(surv):
                if mask:
                    k5p = mask.bit_length() - 1
                    k0 = (idx >> 12) & 0xF
                    k1 = (idx >> 8) & 0xF
                    k2 = (idx >> 4) & 0xF
                    k3 = idx & 0xF
                    found = (k0, k1, k2, k3, k5p)
                    break
            assert found is not None
            p0, p1, p2, p3 = INV_DIAG_POS[c]
            recovered_k6[p0], recovered_k6[p1], recovered_k6[p2], recovered_k6[p3] = found[:4]
            recovered_k5p_row0.append(found[4])

    recovered_master = _sr_invert_key_schedule(recovered_k6, rounds=6) if unique_all else []

    # Independent black-box re-encryption verification on 16 fresh random plaintexts
    reenc_ok = False
    if unique_all:
        rec_rks = _sr_expand_key(recovered_master, rounds=6)
        reenc_ok = all(
            _sr_encrypt_fast(p, rec_rks, 6, final_mc=False) == _sr_encrypt_fast(p, rks, 6, final_mc=False)
            for p in ([rng.randrange(16) for _ in range(16)] for _ in range(16))
        )

    master_hex = "".join(f"{x:x}" for x in master_key)
    rec_hex = "".join(f"{x:x}" for x in recovered_master)
    elapsed = round(time.perf_counter() - t0, 4)
    verified = unique_all and (recovered_master == master_key) and reenc_ok

    return {
        "probe": "sr_6r_blackbox_partial_sums_integral_attack",
        "cipher": "Small-Scale AES SR(6, 4, 4, 4) (Cid-Murphy-Robshaw FSE 2005)",
        "attack_model": "100% black-box chosen-plaintext Partial-Sums Integral (Ferguson et al. FSE 2000)",
        "rounds": 6,
        "sets_used": sets_used,
        "chosen_plaintexts_used": sets_used * 65536,
        "column_survivor_progression": alive_history,
        "final_column_candidates": col_alive,
        "master_key_hex": master_hex,
        "recovered_master_key_hex": rec_hex,
        "recovered_k5_equiv_row0": [f"{v:x}" for v in recovered_k5p_row0],
        "reencryption_verified": reenc_ok,
        "elapsed_seconds": elapsed,
        "full_aes128_scaling": {
            "6r_partial_sums_data": "2^35 chosen plaintexts (6 sets x 2^32)",
            "6r_partial_sums_time": "2^46.4 (Partial Sums + FFT)",
            "7r_ds_mitm_data_time": "2^97 CP / 2^92.4 time",
            "10r_single_key_best_known": "2^126.18 (Biclique, impractical)",
        },
        "model_boundary": (
            "Genuine 100% black-box 6-round CPA full key recovery on Small-Scale AES SR(6,4,4,4) "
            "(64-bit key, identical 4x4 MDS structure). Same Partial-Sums attack on full 128-bit "
            "6-round AES-128 costs ~2^35 CP / 2^46.4 time; full 10-round black-box AES-128 remains unbroken."
        ),
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 2. Mixture Differential Cryptanalysis Distinguisher (Grassi, EUROCRYPT 2018)
# ---------------------------------------------------------------------------
def _swap_aes_diag0(p1: bytes, p2: bytes) -> Tuple[bytes, bytes]:
    a, b = bytearray(p1), bytearray(p2)
    for idx in (0, 5, 10, 15):
        a[idx], b[idx] = b[idx], a[idx]
    return bytes(a), bytes(b)


def _has_zero_inv_diag_sr(c1: Sequence[int], c2: Sequence[int]) -> int:
    """Return 4-bit mask of which inverse-diagonals are completely zero in c1 ^ c2."""
    mask = 0
    for d in range(4):
        p0, p1, p2, p3 = INV_DIAG_POS[d]
        if c1[p0] == c2[p0] and c1[p1] == c2[p1] and c1[p2] == c2[p2] and c1[p3] == c2[p3]:
            mask |= 1 << d
    return mask


def blackbox_mixture_differential_distinguisher(
    *,
    aes_trials: int = 64,
    sr_pairs: int = 65536,
    seed: int = 42,
) -> Dict[str, Any]:
    """Empirical verification of Grassi's Mixture Differential Cryptanalysis
    (EUROCRYPT 2018) in two concrete regimes:

    1. Real 128-bit AES-128 (2 full rounds): verifies 100% exact mixture-difference
       invariance: for any (P1, P2) differing in 2 diagonals (D_{0,1}) and its
       diagonal-0 swap mixture (P3, P4), E2(P1) ^ E2(P2) == E2(P3) ^ E2(P4).
    2. Small-Scale AES SR(4, 4, 4, 4) (4 rounds, no final MixColumns): pure
       black-box 4-round Mixture Differential distinguisher. Whenever a 2-diagonal
       pair (P1, P2) produces a zero inverse-diagonal in C1 ^ C2, its swapped
       mixture pair (P3, P4) produces the EXACT SAME zero inverse-diagonal 100%
       of the time (versus 2^-16 for a random permutation)!
    """
    t0 = time.perf_counter()
    rng = random.Random(seed)

    # Part A: Real 128-bit AES-128 exact 2-full-round mixture-difference invariance
    aes_key = bytes(rng.getrandbits(8) for _ in range(16))
    aes_2r = AesReducedCipher(aes_key, rounds=2, final_mixcolumns=True)
    aes_2r_exact = 0
    for _ in range(aes_trials):
        p1 = bytearray(rng.getrandbits(8) for _ in range(16))
        p2 = bytearray(p1)
        # Modify diagonal 0 (0,5,10,15) and diagonal 1 (4,9,14,3)
        for idx in (0, 5, 10, 15, 4, 9, 14, 3):
            p2[idx] ^= rng.randint(1, 255)
        p3, p4 = _swap_aes_diag0(bytes(p1), bytes(p2))
        e1 = aes_2r.encrypt_block(bytes(p1))
        e2 = aes_2r.encrypt_block(bytes(p2))
        e3 = aes_2r.encrypt_block(p3)
        e4 = aes_2r.encrypt_block(p4)
        d12 = bytes(a ^ b for a, b in zip(e1, e2))
        d34 = bytes(a ^ b for a, b in zip(e3, e4))
        if d12 == d34:
            aes_2r_exact += 1

    # Part B: Pure black-box 4-round Mixture Differential distinguisher on SR(4,4,4,4)
    # Build 2^10 = 1024 plaintexts in 2 diagonals? Better: test pairs in D_{0,1}
    # by hashing ciphertexts by inverse-diagonal 0..3 to find ALL zero-inv-diag collisions
    # among pairs in D_{0,1}, then query the black-box oracle on their swapped mixture pairs!
    sr_key = [rng.randrange(16) for _ in range(16)]
    sr_rks = _sr_expand_key(sr_key, rounds=4)

    # Generate 2^9 = 512 plaintexts in coset of D_{0,1}: gives 512*511/2 = 130,816 pairs!
    # Expected zero-inv-diag collisions across 4 inverse-diagonals: 4 * 130816 / 65536 ~= 8.0!
    n_texts = max(256, int((2 * sr_pairs) ** 0.5))
    base_pt = [rng.randrange(16) for _ in range(16)]
    pts: List[List[int]] = []
    cts: List[List[int]] = []
    seen_d01 = set()
    while len(pts) < n_texts:
        d0_vals = tuple(rng.randrange(16) for _ in range(4))
        d1_vals = tuple(rng.randrange(16) for _ in range(4))
        key_d01 = (d0_vals, d1_vals)
        if key_d01 in seen_d01:
            continue
        seen_d01.add(key_d01)
        pt = list(base_pt)
        for pos, val in zip(DIAG_POS[0], d0_vals):
            pt[pos] = val
        for pos, val in zip(DIAG_POS[1], d1_vals):
            pt[pos] = val
        pts.append(pt)
        cts.append(_sr_encrypt_fast(pt, sr_rks, 4, final_mc=False))

    # Index ciphertexts by each inverse-diagonal to find colliding pairs (P1, P2) in O(N)
    collisions_found = 0
    mixture_exact_matches = 0
    for d in range(4):
        p0, p1, p2, p3 = INV_DIAG_POS[d]
        buckets: Dict[Tuple[int, int, int, int], List[int]] = {}
        for idx, ct in enumerate(cts):
            sig = (ct[p0], ct[p1], ct[p2], ct[p3])
            buckets.setdefault(sig, []).append(idx)
        for idxs in buckets.values():
            if len(idxs) < 2:
                continue
            for a_i in range(len(idxs)):
                for b_i in range(a_i + 1, len(idxs)):
                    i, j = idxs[a_i], idxs[b_i]
                    pa, pb = pts[i], pts[j]
                    # Skip trivial pairs where diagonal 0 or diagonal 1 is identical
                    if all(pa[p] == pb[p] for p in DIAG_POS[0]) or all(pa[p] == pb[p] for p in DIAG_POS[1]):
                        continue
                    collisions_found += 1
                    # Form swapped mixture pair (P3, P4) by swapping diagonal 0
                    p3_pt, p4_pt = list(pa), list(pb)
                    for pos in DIAG_POS[0]:
                        p3_pt[pos], p4_pt[pos] = p4_pt[pos], p3_pt[pos]
                    c3 = _sr_encrypt_fast(p3_pt, sr_rks, 4, final_mc=False)
                    c4 = _sr_encrypt_fast(p4_pt, sr_rks, 4, final_mc=False)
                    if _has_zero_inv_diag_sr(c3, c4) & (1 << d):
                        mixture_exact_matches += 1

    elapsed = round(time.perf_counter() - t0, 4)
    verified = (
        aes_2r_exact == aes_trials
        and collisions_found >= 1
        and mixture_exact_matches == collisions_found
    )
    return {
        "probe": "aes_mixture_differential_distinguisher",
        "paper": "Grassi, Mixture Differential Cryptanalysis (EUROCRYPT 2018)",
        "aes128_2r_full_mixture_invariance": f"{aes_2r_exact}/{aes_trials}",
        "sr4_plaintexts_queried": n_texts,
        "sr4_pairs_inspected": n_texts * (n_texts - 1) // 2,
        "sr4_zero_inv_diag_collisions": collisions_found,
        "sr4_mixture_pair_exact_matches": f"{mixture_exact_matches}/{collisions_found}",
        "random_permutation_match_prob": "2^-16 (0.0000153)",
        "elapsed_seconds": elapsed,
        "model_boundary": (
            "Real 128-bit AES-128 verifies 100% exact 2-full-round mixture-difference invariance; "
            "Small-Scale AES SR(4,4,4,4) verifies 100% pure black-box 4-round Mixture Differential "
            "distinguisher (every colliding pair's swapped mixture collides in the exact same inverse-diagonal "
            "vs 2^-16 random)."
        ),
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 3. 5-Round Multiple-of-8 Black-Box Distinguisher (Grassi-Rechberger-Ronjom,
#    EUROCRYPT 2017): first secret-key 5-round AES distinguisher in 20 years!
# ---------------------------------------------------------------------------
def _count_inv_diag_collisions_coset(
    rks: List[List[int]],
    rounds: int,
    base_pt: List[int],
) -> List[int]:
    """Encrypt all 2^16 = 65,536 plaintexts of a 1-diagonal coset D_0 + base_pt
    through `rounds`-round SR(r,4,4,4) (no final MixColumns) and count unordered
    pairs colliding on each of the 4 inverse-diagonals.
    """
    counts_cols = [[0] * 65536 for _ in range(4)]
    p0_0, p0_1, p0_2, p0_3 = INV_DIAG_POS[0]
    p1_0, p1_1, p1_2, p1_3 = INV_DIAG_POS[1]
    p2_0, p2_1, p2_2, p2_3 = INV_DIAG_POS[2]
    p3_0, p3_1, p3_2, p3_3 = INV_DIAG_POS[3]
    c0, c1, c2, c3 = counts_cols

    pt = list(base_pt)
    for d0 in range(16):
        pt[0] = d0
        for d1 in range(16):
            pt[5] = d1
            for d2 in range(16):
                pt[10] = d2
                for d3 in range(16):
                    pt[15] = d3
                    ct = _sr_encrypt_fast(pt, rks, rounds, final_mc=False)
                    c0[(ct[p0_0] << 12) | (ct[p0_1] << 8) | (ct[p0_2] << 4) | ct[p0_3]] += 1
                    c1[(ct[p1_0] << 12) | (ct[p1_1] << 8) | (ct[p1_2] << 4) | ct[p1_3]] += 1
                    c2[(ct[p2_0] << 12) | (ct[p2_1] << 8) | (ct[p2_2] << 4) | ct[p2_3]] += 1
                    c3[(ct[p3_0] << 12) | (ct[p3_1] << 8) | (ct[p3_2] << 4) | ct[p3_3]] += 1

    return [sum(k * (k - 1) // 2 for k in col if k >= 2) for col in counts_cols]


def blackbox_5r_multiple_of_8_distinguisher(
    *,
    num_cosets: int = 4,
    seed: int = 42,
) -> Dict[str, Any]:
    """100% BLACK-BOX 5-round Multiple-of-8 Distinguisher
    (Grassi-Rechberger-Ronjom, EUROCRYPT 2017) on Small-Scale AES SR(5, 4, 4, 4).

    For EVERY 1-diagonal coset D_0 + a (2^16 plaintexts) and EVERY inverse-diagonal
    d in {0,1,2,3}, the number N of unordered ciphertext pairs colliding on
    inverse-diagonal d after 5-round SR(5,4,4,4) is GUARANTEED to be a multiple of 8
    (N == 0 mod 8, 100% deterministic), whereas for a random permutation (and 6-round
    SR(6,4,4,4) control), N mod 8 is uniform (probability 1/8 per count, 8^-16 = 2^-48
    across 4 cosets x 4 inverse-diagonals).
    """
    t0 = time.perf_counter()
    rng = random.Random(seed)
    master_key = [rng.randrange(16) for _ in range(16)]
    rks5 = _sr_expand_key(master_key, rounds=5)
    rks6 = _sr_expand_key(master_key, rounds=6)

    r5_counts: List[List[int]] = []
    r6_counts: List[List[int]] = []
    r5_mult8 = 0
    r6_mult8 = 0
    total_checks = num_cosets * 4

    for _ in range(num_cosets):
        base_pt = [rng.randrange(16) for _ in range(16)]
        c5 = _count_inv_diag_collisions_coset(rks5, 5, base_pt)
        c6 = _count_inv_diag_collisions_coset(rks6, 6, base_pt)
        r5_counts.append(c5)
        r6_counts.append(c6)
        r5_mult8 += sum(1 for n in c5 if n % 8 == 0)
        r6_mult8 += sum(1 for n in c6 if n % 8 == 0)

    elapsed = round(time.perf_counter() - t0, 4)
    verified = (r5_mult8 == total_checks) and (r6_mult8 < total_checks)
    return {
        "probe": "sr_5r_blackbox_multiple_of_8_distinguisher",
        "paper": "Grassi-Rechberger-Ronjom, A New Structural-Differential Property of 5-Round AES (EUROCRYPT 2017)",
        "cipher": "Small-Scale AES SR(5, 4, 4, 4) vs SR(6, 4, 4, 4) control",
        "cosets_tested": num_cosets,
        "plaintexts_per_coset": 65536,
        "r5_collision_counts": r5_counts,
        "r5_mod8_zero": f"{r5_mult8}/{total_checks}",
        "r6_control_collision_counts": r6_counts,
        "r6_control_mod8_zero": f"{r6_mult8}/{total_checks}",
        "random_false_positive_prob": f"2^-{3 * total_checks}",
        "elapsed_seconds": elapsed,
        "model_boundary": (
            "100% pure black-box 5-round Multiple-of-8 secret-key distinguisher on SR(5,4,4,4): "
            "all 4*num_cosets inverse-diagonal collision counts are exact multiples of 8 (100% vs 1/8 random); "
            "on full 128-bit 5-round AES-128, each 1-diagonal coset requires 2^32 chosen plaintexts."
        ),
        "verified": verified,
    }
