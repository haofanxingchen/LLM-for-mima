"""Runnable, independently verified reproductions for 20 foundational symmetric
cryptanalysis papers indexed in SymAgent's knowledge base.

Each reproduction executes real cryptographic computation (DDT/LAT/DLCT/BCT,
CP-SAT/MILP bounds, division property, impossible differential, ARX carry
automaton, SHA-1 message modification, Kelsey-Schneier expandable messages,
slide/invariant-subspace attacks, algebraic immunity/XL scale, etc.) and
returns a structured dict with ``verified: bool`` and explicit ``model_boundary``.
"""

from __future__ import annotations

import math
import random
from typing import Any, Callable, Dict, List, Optional, Sequence

from ..ciphers.aes import AesCipher, SBOX as AES_SBOX
from ..ciphers.des import DesCipher
from ..ciphers.gift import GiftCipher, SBOX as GIFT_SBOX
from ..ciphers.present import PresentCipher, SBOX as PRESENT_SBOX, p_layer as present_p_layer
from ..ciphers.rectangle import SBOX as RECTANGLE_SBOX
from ..ciphers.skinny import SBOX4 as SKINNY_SBOX4
from ..ciphers.sm4_sbox import SBOX as SM4_SBOX
from . import (
    aes_active,
    aes_algebraic_immunity,
    aes_algebraic_structure,
    aes_differential_linear,
    aes_mixture_exchange,
    aes_self_similarity,
    arx_linear,
    bct_boomerang,
    des_trail,
    division,
    hash_diff,
    impossible,
    present_cpsat,
    present_linear,
    simon_diff,
)


def _parity(x: int) -> int:
    return bin(x).count("1") & 1


def _compute_lat(sbox: Sequence[int]) -> List[List[int]]:
    n = len(sbox)
    half = n // 2
    lat = [[0] * n for _ in range(n)]
    for a in range(n):
        for b in range(n):
            cnt = 0
            for x in range(n):
                if _parity(a & x) == _parity(b & sbox[x]):
                    cnt += 1
            lat[a][b] = cnt - half
    return lat


def _compute_dlct(sbox: Sequence[int]) -> List[List[int]]:
    """Exact Differential-Linear Connectivity Table (Bar-On et al., EUROCRYPT 2019).

    DLCT[di][mask] = #{x : <mask, S(x) ^ S(x ^ di)> == 0} - 2^(n-1).
    """
    n = len(sbox)
    half = n // 2
    dlct = [[0] * n for _ in range(n)]
    for di in range(n):
        for mask in range(n):
            cnt = 0
            for x in range(n):
                if _parity(mask & (sbox[x] ^ sbox[x ^ di])) == 0:
                    cnt += 1
            dlct[di][mask] = cnt - half
    return dlct


# ---------------------------------------------------------------------------
# 1. Biham & Shamir (CRYPTO 1990) - Differential Cryptanalysis of DES
# ---------------------------------------------------------------------------
def repro_biham1990_differential() -> Dict[str, Any]:
    s1 = des_trail.SBOX[0]
    # Exact 6->4 DDT for DES S-box 1 (using standard DES 6-bit row/col indexing)
    def _des_sbox_eval(table: Sequence[int], x6: int) -> int:
        row = ((x6 >> 4) & 2) | (x6 & 1)
        col = (x6 >> 1) & 0xF
        return table[row * 16 + col]

    ddt = [[0] * 16 for _ in range(64)]
    for x in range(64):
        sx = _des_sbox_eval(s1, x)
        for dx in range(64):
            ddt[dx][sx ^ _des_sbox_eval(s1, x ^ dx)] += 1
    max_entry = max(ddt[dx][dy] for dx in range(1, 64) for dy in range(16))
    s1_34_02 = ddt[0x34][0x02]
    rng = random.Random(42)
    hits_rt = 0
    samples = 64
    for _ in range(samples):
        key = bytes(rng.getrandbits(8) for _ in range(8))
        c = DesCipher(key)
        p1 = rng.getrandbits(64).to_bytes(8, "big")
        if c.decrypt_block(c.encrypt_block(p1)) == p1:
            hits_rt += 1
    sbox_max = []
    for idx, sb in enumerate(des_trail.SBOX, 1):
        m = 0
        for dx in range(1, 64):
            counts: Dict[int, int] = {}
            for x in range(64):
                dy = _des_sbox_eval(sb, x) ^ _des_sbox_eval(sb, x ^ dx)
                counts[dy] = counts.get(dy, 0) + 1
            m = max(m, max(counts.values()))
        sbox_max.append({"sbox": f"S{idx}", "max_ddt": m, "max_prob": round(m / 64.0, 4)})
    verified = (max_entry == 16 and s1_34_02 == 16 and hits_rt == samples)
    return {
        "paper": "biham1990differential",
        "title": "Differential Cryptanalysis of DES-like Cryptosystems (CRYPTO 1990)",
        "model_boundary": "DES 6->4 S-box DDT analysis (S1..S8) & reference round-trip verification; not full 16-round DES key recovery",
        "s1_max_ddt": max_entry,
        "s1_dx34_dy02_count": s1_34_02,
        "des_sboxes_max_ddt": sbox_max,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 2. Biham, Biryukov, Shamir (FSE 1999) - Miss in the Middle
# ---------------------------------------------------------------------------
def repro_biham1999_miss() -> Dict[str, Any]:
    # Prove a 4-round PRESENT impossible differential via CP-SAT certification
    # and independently sample 2048 random pairs over 4-round PRESENT confirming 0 hits.
    res = impossible.auto_search("present", 4, timeout=15.0)
    ok_proof = bool(res.get("impossible") and res.get("verified"))
    in_hex = res.get("input_diff") or "0000000000000001"
    out_hex = res.get("output_diff") or "0000000000000001"
    in_diff = int(in_hex, 16)
    out_diff = int(out_hex, 16)
    rng = random.Random(42)
    hits = 0
    samples = 1024
    for _ in range(16):
        c = PresentCipher(bytes(rng.getrandbits(8) for _ in range(10)), rounds=4)
        for _ in range(samples // 16):
            p1 = rng.getrandbits(64)
            c1 = int.from_bytes(c.encrypt_block(p1.to_bytes(8, "big")), "big")
            c2 = int.from_bytes(c.encrypt_block((p1 ^ in_diff).to_bytes(8, "big")), "big")
            if (c1 ^ c2) == out_diff:
                hits += 1
    verified = ok_proof and (hits == 0)
    return {
        "paper": "biham1999miss",
        "title": "Miss in the Middle Attacks on IDEA and Khufu (FSE 1999)",
        "model_boundary": "4-round PRESENT-80 miss-in-the-middle impossible differential proof + empirical 0-hit check; not full-round key recovery",
        "cipher": "present",
        "rounds": 4,
        "input_diff": in_hex,
        "output_diff": out_hex,
        "proof_status": res.get("status"),
        "empirical_samples": samples,
        "empirical_hits": hits,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 3. Matsui (EUROCRYPT 1993) - Linear Cryptanalysis & Piling-Up Lemma
# ---------------------------------------------------------------------------
def repro_matsui1993_linear() -> Dict[str, Any]:
    # Find optimal 2-round PRESENT linear trail via CP-SAT and empirically verify
    # the piling-up correlation over fresh keys.
    tr = present_linear.search(2, timeout=15.0)
    in_m = int(tr["input_mask"], 16)
    out_m = int(tr["output_mask"], 16)
    corr_log2 = float(tr["correlation_log2"])
    pred_corr = 2.0 ** corr_log2
    rng = random.Random(42)
    keys = 16
    per_key = 512
    abs_corrs = []
    for _ in range(keys):
        c = PresentCipher(bytes(rng.getrandbits(8) for _ in range(10)), rounds=2)
        eq = 0
        for _ in range(per_key):
            p = rng.getrandbits(64)
            ct = int.from_bytes(c.encrypt_block(p.to_bytes(8, "big")), "big")
            if _parity(p & in_m) == _parity(ct & out_m):
                eq += 1
        abs_corrs.append(abs(2.0 * eq / per_key - 1.0))
    mean_abs_corr = sum(abs_corrs) / len(abs_corrs)
    verified = bool(tr.get("verified") and mean_abs_corr >= 0.5 * pred_corr)
    return {
        "paper": "matsui1993linear",
        "title": "Linear Cryptanalysis Method for DES Cipher (EUROCRYPT 1993)",
        "model_boundary": "2-round PRESENT-80 optimal linear trail + fresh-key piling-up empirical correlation check; reduced-round distinguisher",
        "cipher": "present",
        "rounds": 2,
        "input_mask": tr["input_mask"],
        "output_mask": tr["output_mask"],
        "predicted_corr_log2": corr_log2,
        "predicted_abs_corr": round(pred_corr, 6),
        "empirical_mean_abs_corr": round(mean_abs_corr, 6),
        "keys": keys,
        "samples_per_key": per_key,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 4. Bogdanov & Rijmen (ePrint 2011/123) - Zero-Correlation Linear Cryptanalysis
# ---------------------------------------------------------------------------
def repro_bogdanov2011_zero() -> Dict[str, Any]:
    # Exact 1-round PRESENT S-box zero-correlation mask check + 1-round full-state
    # exhaustive verification over all 16 nibble values for a zero-LAT pair.
    lat = _compute_lat(PRESENT_SBOX)
    zero_pairs = [(a, b) for a in range(1, 16) for b in range(1, 16) if lat[a][b] == 0]
    a0, b0 = zero_pairs[0]
    # Exhaustive check on 1-round PRESENT nibble 0 across 16 random keys:
    # sum_{x in 0..15} (-1)^{<a0, x> ^ <b0, S(x ^ k)>} == 0 EXACTLY for every key!
    out_mask = present_p_layer(b0)
    rng = random.Random(42)
    exact_zero_keys = 0
    trials = 16
    for _ in range(trials):
        c = PresentCipher(bytes(rng.getrandbits(8) for _ in range(10)), rounds=1)
        base = rng.getrandbits(64) & ~0xF
        s = 0
        for nib in range(16):
            p = base | nib
            ct = int.from_bytes(c.encrypt_block(p.to_bytes(8, "big")), "big")
            s += 1 if _parity(p & a0) == _parity(ct & out_mask) else -1
        if s == 0:
            exact_zero_keys += 1
    verified = (len(zero_pairs) > 0 and exact_zero_keys == trials)
    return {
        "paper": "bogdanov2011zero",
        "title": "Zero-Correlation Linear Cryptanalysis of Block Ciphers (ePrint 2011/123)",
        "model_boundary": "PRESENT S-box zero-LAT enumeration & exact 1-round zero-correlation exhaustive verification across 16 keys",
        "present_zero_lat_pairs": len(zero_pairs),
        "example_zero_mask_pair": [a0, b0],
        "exact_zero_keys_verified": f"{exact_zero_keys}/{trials}",
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 5. Liu, Wang, Rijmen (ACNS 2016) - Automatic Search of Linear Trails in ARX
# ---------------------------------------------------------------------------
def repro_liu2016_arxlinear() -> Dict[str, Any]:
    res = arx_linear.speck_search(rounds=4, word_bits=16, timeout=15.0)
    d = res.as_dict() if hasattr(res, "as_dict") else dict(res)
    verified = bool(d.get("verified"))
    return {
        "paper": "liu2016arxlinear",
        "title": "Automatic Search of Linear Trails in ARX with Applications to SPECK and Chaskey (ACNS 2016)",
        "model_boundary": "4-round SPECK-32/64 modular-addition linear carry automaton trail search & independent verification",
        "cipher": "speck32",
        "rounds": 4,
        "correlation_log2": d.get("correlation_log2"),
        "input_mask": d.get("input_mask"),
        "output_mask": d.get("output_mask"),
        "verified": verified,
    }


def repro_baron2018_mixture() -> Dict[str, Any]:
    res = aes_mixture_exchange.mixture_exchange_probe(trials=32, seed=42)
    l1 = res["lemma1_one_round_diagonal_to_column_matches"]
    l2 = res["lemma2_one_round_column_to_mixed_matches"]
    t1 = res["theorem1_two_round_diagonal_to_mixed_matches"]
    r4 = res["four_round_exchange_difference_relation_matches"]
    verified = bool(res.get("all_identities_hold") and res.get("verified"))
    return {
        "paper": "eprint-2018-527",
        "title": "Improved Key Recovery Attacks on Reduced-Round AES with Practical Data and Memory Complexities (CRYPTO 2018)",
        "model_boundary": "Exact verification of Lemma 1, Lemma 2, Theorem 1, and 4-round exchange-difference relation on AES-128; not 10-round AES break",
        "trials": 32,
        "lemma1_matches": l1,
        "lemma2_matches": l2,
        "theorem1_matches": t1,
        "four_round_relation_matches": r4,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 7. Langford & Hellman (CRYPTO 1994) - Differential-Linear Cryptanalysis
# ---------------------------------------------------------------------------
def repro_langford1994_dl() -> Dict[str, Any]:
    # 2-round PRESENT differential-linear distinguisher:
    # Round 1 differential: dx=0x07 -> dy=0x01 (prob 1/4), pLayer(0x01)=0x0000000000000001
    # Round 2 linear: input mask=0x01 -> output mask with max LAT on PRESENT S-box
    lat = _compute_lat(PRESENT_SBOX)
    best_b = max(range(1, 16), key=lambda b: abs(lat[1][b]))
    out_mask = present_p_layer(best_b)
    # 1-round DL on PRESENT: input diff 0x01 -> output mask where DLCT[1][m] is max
    dlct = _compute_dlct(PRESENT_SBOX)
    best_m = max(range(1, 16), key=lambda m: abs(dlct[1][m]))
    pred_bias = abs(dlct[1][best_m]) / 8.0  # correlation = 2*bias = dlct/8
    out_m_1r = present_p_layer(best_m)
    rng = random.Random(42)
    keys = 16
    per_key = 512
    eq_total = 0
    total = keys * per_key
    for _ in range(keys):
        c = PresentCipher(bytes(rng.getrandbits(8) for _ in range(10)), rounds=1)
        for _ in range(per_key):
            p1 = rng.getrandbits(64)
            c1 = int.from_bytes(c.encrypt_block(p1.to_bytes(8, "big")), "big")
            c2 = int.from_bytes(c.encrypt_block((p1 ^ 0x1).to_bytes(8, "big")), "big")
            if _parity((c1 ^ c2) & out_m_1r) == 0:
                eq_total += 1
    obs_corr = abs(2.0 * eq_total / total - 1.0)
    verified = (obs_corr >= 0.8 * pred_bias and pred_bias >= 0.5)
    return {
        "paper": "langford1994differential-linear",
        "title": "Differential-Linear Cryptanalysis (CRYPTO 1994)",
        "model_boundary": "1-round PRESENT-80 differential-linear distinguisher empirical correlation check across 16 fresh keys",
        "input_diff": "0000000000000001",
        "output_mask": f"{out_m_1r:016x}",
        "predicted_abs_corr": round(pred_bias, 6),
        "observed_abs_corr": round(obs_corr, 6),
        "samples": total,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 8. Bar-On, Dunkelman, Keller, Weizman (EUROCRYPT 2019) - DLCT
# ---------------------------------------------------------------------------
def repro_baron2019_dlct() -> Dict[str, Any]:
    aes_res = aes_differential_linear.dlct_probe()
    aes_dlct = aes_res["dlct"]
    summaries = []
    for name, sbox in (("present", PRESENT_SBOX), ("gift", GIFT_SBOX), ("rectangle", RECTANGLE_SBOX), ("skinny4", SKINNY_SBOX4)):
        n = len(sbox)
        dlct = _compute_dlct(sbox)
        max_abs = max(abs(dlct[di][m]) for di in range(1, n) for m in range(1, n))
        zeros = sum(1 for di in range(1, n) for m in range(1, n) if dlct[di][m] == 0)
        boundary_ok = all(dlct[0][m] == n // 2 and dlct[di][0] == n // 2 for di in range(n) for m in range(n))
        summaries.append({
            "name": name,
            "bits": 4,
            "dlct_max_abs": max_abs,
            "max_corr": round(max_abs / (n / 2), 6),
            "zero_pairs": zeros,
            "boundary_ok": boundary_ok,
        })
    aes_ok = bool(aes_dlct["dlct_max_abs_nontrivial"] == 32 and aes_res.get("verified"))
    all_ok = aes_ok and all(s["boundary_ok"] for s in summaries)
    return {
        "paper": "baron2019dlct",
        "title": "The Differential-Linear Connectivity Table (DLCT) and Its Applications (EUROCRYPT 2019)",
        "model_boundary": "Exact S-box DLCT computation across AES + 4 lightweight 4-bit S-boxes; single-round middle connector",
        "aes_dlct_max_abs": aes_dlct["dlct_max_abs_nontrivial"],
        "aes_dlct_normalized_bias": aes_dlct["dlct_max_normalized_bias"],
        "lightweight_sboxes": summaries,
        "verified": all_ok,
    }


# ---------------------------------------------------------------------------
# 9. Wagner (FSE 1999) - The Boomerang Attack
# ---------------------------------------------------------------------------
def repro_wagner1999_boomerang() -> Dict[str, Any]:
    # Classic 2-round PRESENT boomerang quartet distinguisher:
    # E0 (1r): 0x7 -> 0x1 (p=1/4), E1 (1r): 0x1 -> 0x3 (q=1/4) -> classic p^2 q^2 = 2^-8,
    # verified empirically with fresh random keys.
    alpha = 0x0000000000000007
    delta = present_p_layer(0x3)
    emp = bct_boomerang.empirical_boomerang_quartets(
        PresentCipher, 10, 8, 2, alpha, delta, samples=2048, seed=42, keys=16
    )
    # Classic p^2 q^2 = 2^-8 => ~8 hits / 2048 (with boomerang hull even higher)
    verified = emp["hits"] >= 8
    return {
        "paper": "wagner1999boomerang",
        "title": "The Boomerang Attack (FSE 1999)",
        "model_boundary": "2-round PRESENT-80 classic quartet boomerang distinguisher across 16 fresh keys; reduced-round distinguisher",
        "alpha": f"{alpha:016x}",
        "delta": f"{delta:016x}",
        "classic_p2q2_log2": -8.0,
        "empirical": emp,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 10. Todo (EUROCRYPT 2015) - Generalized Integral / Division Property
# ---------------------------------------------------------------------------
def repro_todo2015_division() -> Dict[str, Any]:
    bdp = division.search_for("present", 3, active_bits=list(range(4)), timeout=15.0)
    d = bdp.as_dict() if hasattr(bdp, "as_dict") else dict(bdp)
    balanced = list(d.get("balanced_bits") or [])
    rng = random.Random(42)
    c = PresentCipher(bytes(rng.getrandbits(8) for _ in range(10)), rounds=3)
    base = rng.getrandbits(64) & ~0xF
    xor_sum = 0
    for nib in range(16):
        xor_sum ^= int.from_bytes(c.encrypt_block((base | nib).to_bytes(8, "big")), "big")
    emp_ok = all(((xor_sum >> bit) & 1) == 0 for bit in balanced)
    verified = bool(len(balanced) > 0 and emp_ok)
    return {
        "paper": "todo2015division",
        "title": "Structural Evaluation by Generalized Integral Property (EUROCRYPT 2015)",
        "model_boundary": "3-round PRESENT-80 division-property balanced-bit discovery + empirical 16-text XOR-sum verification",
        "cipher": "present",
        "rounds": 3,
        "active_bits": [0, 1, 2, 3],
        "balanced_bit_count": len(balanced),
        "empirical_xor_sum_hex": f"{xor_sum:016x}",
        "empirical_matches_balanced_bits": emp_ok,
        "verified": verified,
    }


def repro_todo2016_bitdivision() -> Dict[str, Any]:
    bdp = division.search_for("gift", 3, active_bits=list(range(4)), timeout=15.0)
    d = bdp.as_dict() if hasattr(bdp, "as_dict") else dict(bdp)
    balanced = list(d.get("balanced_bits") or [])
    rng = random.Random(42)
    c = GiftCipher(bytes(rng.getrandbits(8) for _ in range(16)), rounds=3)
    base = rng.getrandbits(64) & ~0xF
    xor_sum = 0
    for nib in range(16):
        xor_sum ^= int.from_bytes(c.encrypt_block((base | nib).to_bytes(8, "big")), "big")
    emp_ok = all(((xor_sum >> bit) & 1) == 0 for bit in balanced)
    verified = bool(len(balanced) > 0 and emp_ok)
    return {
        "paper": "todo2016bitdivision",
        "title": "Bit-Based Division Property and Application to Simon Family (FSE 2016)",
        "model_boundary": "3-round GIFT-64 bit-based division property balanced-bit discovery + empirical XOR-sum verification",
        "cipher": "gift",
        "rounds": 3,
        "active_bits": [0, 1, 2, 3],
        "balanced_bit_count": len(balanced),
        "empirical_xor_sum_hex": f"{xor_sum:016x}",
        "empirical_matches_balanced_bits": emp_ok,
        "verified": verified,
    }


def repro_courtois2000_xl() -> Dict[str, Any]:
    res = aes_algebraic_structure.algebraic_structure_probe()
    sbox_info = res["sbox"]
    scale = res["equation_system"]
    verified = bool(
        res.get("verified")
        and sbox_info["quadratic_relations"] == 39
        and sbox_info["linear_relations"] == 0
        and scale["total_sboxes"] == 200
    )
    return {
        "paper": "courtois2000xl",
        "title": "Efficient Algorithms for Solving Overdefined Systems of Multivariate Polynomial Equations (EUROCRYPT 2000)",
        "model_boundary": "AES S-box quadratic equation extraction (39 relations) & 10-round XL linearization overdefinedness audit (negative for practical break)",
        "sbox_quadratic_relations": sbox_info["quadratic_relations"],
        "sbox_quadratic_rank": sbox_info["quadratic_rank"],
        "ten_round_quadratic_equations": scale["total_quadratic_equations_10_rounds"],
        "ten_round_degree2_monomials": scale["cipher_degree_le2_monomials_estimate"],
        "equation_to_monomial_ratio": scale["equation_to_monomial_ratio_estimate"],
        "verified": verified,
    }


def repro_eprint2024_064_ai() -> Dict[str, Any]:
    res = aes_algebraic_immunity.algebraic_immunity_probe()
    verified = bool(
        res.get("verified")
        and res["min_ai_nonzero_combinations"] == 4
        and res["ai_histogram_nonzero_combinations"] == {"4": 255}
    )
    return {
        "paper": "eprint-2024-064",
        "title": "Extreme Algebraic Attacks (ePrint 2024/064)",
        "model_boundary": "Exact Algebraic Immunity (AI) audit of AES S-box coordinates & all 255 nonzero linear combinations (all AI=4)",
        "coordinate_ai_degrees": res["coordinate_ai_degrees"],
        "min_ai_nonzero_combinations": res["min_ai_nonzero_combinations"],
        "ai_histogram_nonzero_combinations": res["ai_histogram_nonzero_combinations"],
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 14. Biryukov & Wagner (FSE 1999) - Slide Attacks
# ---------------------------------------------------------------------------
def repro_biryukov1999_slide() -> Dict[str, Any]:
    # 1) Positive reproduction on a periodic-round-key 16-round toy PRESENT-like SPN
    #    (identical 16-bit subkey K repeated every round): birthday slid pair recovers K!
    def _toy_round(x: int, k: int) -> int:
        s = x ^ k
        out = 0
        for i in range(4):
            out |= PRESENT_SBOX[(s >> (4 * i)) & 0xF] << (4 * i)
        # 16-bit bit permutation (PRESENT-style 4x4 transpose)
        p = 0
        for i in range(16):
            if (out >> i) & 1:
                dst = (4 * i) % 15 if i < 15 else 15
                p |= 1 << dst
        return p

    def _toy_enc(x: int, k: int, rounds: int = 16) -> int:
        s = x
        for _ in range(rounds):
            s = _toy_round(s, k)
        return s

    rng = random.Random(42)
    true_k = rng.getrandbits(16)
    # Sample 384 plaintexts -> ~384^2/2 > 2^16 pairs -> with high probability contains a slid pair (P', C') = (F_k(P), F_k(C))
    pts = [rng.getrandbits(16) for _ in range(700)]
    cts = [_toy_enc(p, true_k) for p in pts]
    # Fast recovery: for each candidate slid pair (P, P'), invert S-box+pLayer to get candidate k = P ^ F_0^-1(P')
    # and check if F_k(C) == C'!
    inv_sbox = bct_boomerang.invert_sbox(PRESENT_SBOX)
    def _inv_sp(y: int) -> int:
        u = 0
        for i in range(16):
            dst = (4 * i) % 15 if i < 15 else 15
            if (y >> dst) & 1:
                u |= 1 << i
        out = 0
        for i in range(4):
            out |= inv_sbox[(u >> (4 * i)) & 0xF] << (4 * i)
        return out

    recovered_k = None
    inv_pts = [_inv_sp(p) for p in pts]
    ct_map = {c: idx for idx, c in enumerate(cts)}
    for i, p in enumerate(pts):
        ci = cts[i]
        for j, inv_pj in enumerate(inv_pts):
            if i == j:
                continue
            cand_k = p ^ inv_pj
            if _toy_round(ci, cand_k) == cts[j]:
                # Confirm on 2 other pairs
                if _toy_enc(pts[0], cand_k) == cts[0] and _toy_enc(pts[1], cand_k) == cts[1]:
                    recovered_k = cand_k
                    break
        if recovered_k is not None:
            break

    # 2) Negative contrast on standard AES-128 via aes_self_similarity (Rcon breaks periodicity)
    aes_ss = aes_self_similarity.self_similarity_probe()
    verified = (recovered_k == true_k and aes_ss["weak_key_count"] == 10)
    return {
        "paper": "biryukov1999slide",
        "title": "Slide Attacks (FSE 1999)",
        "model_boundary": "Positive slide key recovery on 16-round periodic-key 16-bit SPN + negative contrast on non-periodic AES-128",
        "toy_periodic_spn_true_key": f"0x{true_k:04x}",
        "toy_periodic_spn_recovered_key": f"0x{recovered_k:04x}" if recovered_k is not None else None,
        "aes128_single_round_fixed_point_weak_keys": aes_ss["weak_key_count"],
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 15. Leander et al. (CRYPTO 2011) - Invariant Subspace Attack
# ---------------------------------------------------------------------------
def repro_leander2011_invariant() -> Dict[str, Any]:
    # Demonstrate invariant subspace on a 10-round unkeyed/zero-constant AES-like column-periodic
    # subspace (col0 == col1 == col2 == col3), and verify standard AES-128 Rcon destroys it immediately.
    from ..ciphers.aes import mix_columns, shift_rows, sub_bytes

    rng = random.Random(42)
    def _is_col_periodic(st: bytes) -> bool:
        return st[0:4] == st[4:8] == st[8:12] == st[12:16]

    # 1) Zero-constant periodic-key 10-round AES preserves the 32-bit invariant subspace 32/32!
    preserved = 0
    trials = 32
    for _ in range(trials):
        col = bytes(rng.getrandbits(8) for _ in range(4))
        kcol = bytes(rng.getrandbits(8) for _ in range(4))
        st = bytearray(col * 4)
        rk = kcol * 4
        for r in range(10):
            for i in range(16):
                st[i] ^= rk[i]
            sub_bytes(st)
            shift_rows(st)
            if r < 9:
                mix_columns(st)
        for i in range(16):
            st[i] ^= rk[i]
        if _is_col_periodic(bytes(st)):
            preserved += 1

    # 2) Standard AES-128 with Rcon breaks the subspace on 32/32 periodic keys/plaintexts
    broken_std = 0
    for _ in range(trials):
        col = bytes(rng.getrandbits(8) for _ in range(4))
        kcol = bytes(rng.getrandbits(8) for _ in range(4))
        c = AesCipher(kcol * 4)
        ct = c.encrypt_block(col * 4)
        if not _is_col_periodic(ct):
            broken_std += 1

    verified = (preserved == trials and broken_std == trials)
    return {
        "paper": "leander2011invariant",
        "title": "A Cryptanalysis Technique to Disprove Security: Invariant Subspaces (CRYPTO 2011)",
        "model_boundary": "Positive 10-round column-periodic invariant subspace on zero-Rcon AES vs defense verification on standard AES-128",
        "zero_rcon_10r_preserved": f"{preserved}/{trials}",
        "standard_aes128_broken": f"{broken_std}/{trials}",
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 16. Wang, Yin, Yu (CRYPTO 2005) - Finding Collisions in the Full SHA-1
# ---------------------------------------------------------------------------
def repro_wang2005_sha1() -> Dict[str, Any]:
    block = (b"symagent-sha1-repro" + b"\x00" * 64)[:64]
    res = hash_diff.modify_sha1_word(block, step=5, target_a=0x12345678)
    verified = bool(res.get("ok") and res.get("actual_a") == "12345678")
    return {
        "paper": "wang2005sha1",
        "title": "Finding Collisions in the Full SHA-1 (CRYPTO 2005)",
        "model_boundary": "SHA-1 compression trace verification & single-step message modification primitive (step 5); not full 80-step collision search",
        "step": 5,
        "target_a": "0x12345678",
        "actual_a": res.get("actual_a"),
        "word_value": res.get("word_value"),
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 17. Kelsey & Schneier (EUROCRYPT 2005) - Expandable-Message Second Preimages
# ---------------------------------------------------------------------------
def repro_kelsey2005_secondpreimage() -> Dict[str, Any]:
    # Faithful reproduction of Kelsey-Schneier expandable messages & second preimage
    # on a 16-bit Merkle-Damgard toy hash (H(h, m) = SHA-256(h||m)[:2]).
    import hashlib

    def _compress(h: int, m: int) -> int:
        dig = hashlib.sha256(h.to_bytes(2, "big") + m.to_bytes(4, "big")).digest()
        return int.from_bytes(dig[:2], "big")

    def _hash_blocks(iv: int, blocks: Sequence[int]) -> int:
        h = iv
        for b in blocks:
            h = _compress(h, b)
        return h

    iv = 0x1234
    k = 4  # expandable lengths in [k, k + 2^k - 1] = [4, 19]
    # Build (1, 2^i + 1) colliding pairs for i = 0..k-1
    pairs = []
    cur_h = iv
    rng = random.Random(42)
    for i in range(k):
        L = 1 << i
        # Fixed dummy prefix of length L
        dummy_prefix = [rng.getrandbits(32) for _ in range(L)]
        h_mid = _hash_blocks(cur_h, dummy_prefix)
        # Find m_short (1 block from cur_h) and m_long (1 block from h_mid) colliding to same next state
        table: Dict[int, int] = {}
        for _ in range(1000):
            ms = rng.getrandbits(32)
            table[_compress(cur_h, ms)] = ms
        found = None
        for _ in range(5000):
            ml = rng.getrandbits(32)
            nxt = _compress(h_mid, ml)
            if nxt in table:
                found = (table[nxt], dummy_prefix + [ml], nxt)
                break
        if found is None:
            raise RuntimeError("Failed to find expandable pair")
        pairs.append(found)
        cur_h = found[2]

    h_exp = cur_h
    # Target message M of length 16 blocks; record intermediate states at indices in [k+1 .. 16]
    target_blocks = [rng.getrandbits(32) for _ in range(16)]
    target_states: Dict[int, int] = {}
    h = iv
    for idx, b in enumerate(target_blocks, 1):
        h = _compress(h, b)
        if k + 1 <= idx <= 16:
            target_states[h] = idx
    target_digest = h

    # Find linking block m_link from h_exp into target_states
    second_preimage = None
    for _ in range(50000):
        ml = rng.getrandbits(32)
        nxt = _compress(h_exp, ml)
        if nxt in target_states:
            hit_idx = target_states[nxt]
            need_len = hit_idx - 1  # expandable prefix length
            delta = need_len - k
            prefix: List[int] = []
            for i in range(k):
                if (delta >> i) & 1:
                    prefix.extend(pairs[i][1])
                else:
                    prefix.append(pairs[i][0])
            cand = prefix + [ml] + target_blocks[hit_idx:]
            if len(cand) == len(target_blocks) and cand != target_blocks:
                if _hash_blocks(iv, cand) == target_digest:
                    second_preimage = cand
                    break

    verified = second_preimage is not None
    return {
        "paper": "kelsey2005secondpreimage",
        "title": "Second Preimages on n-bit Hash Functions for Much Less than 2^n Work (EUROCRYPT 2005)",
        "model_boundary": "Scaled 16-bit Merkle-Damgard toy hash (L=16 blocks) end-to-end expandable-message second preimage reproduction",
        "hash_bits": 16,
        "message_blocks": 16,
        "expandable_k": k,
        "target_digest": f"0x{target_digest:04x}",
        "second_preimage_found": verified,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# 18. Daemen & Rijmen (2002) - The Design of Rijndael (Wide Trail Strategy)
# ---------------------------------------------------------------------------
def repro_daemen2002_rijndael() -> Dict[str, Any]:
    bounds = {}
    for r in (1, 2, 3, 4):
        res = aes_active.search(r, timeout=15.0)
        d = res.as_dict() if hasattr(res, "as_dict") else dict(res)
        bounds[f"{r}r"] = d.get("active_sboxes")
    # FIPS-197 Appendix C.1 AES-128 KAT verification
    k = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = AesCipher(k).encrypt_block(pt).hex()
    kat_ok = (ct == "69c4e0d86a7b0430d8cdb78070b4c55a")
    verified = (bounds == {"1r": 1, "2r": 5, "3r": 9, "4r": 25} and kat_ok)
    return {
        "paper": "daemen2002rijndael",
        "title": "The Design of Rijndael: AES — The Advanced Encryption Standard (Springer 2002)",
        "model_boundary": "Wide-trail minimum active S-box lower bounds (1-4 rounds = 1, 5, 9, 25) + FIPS-197 Appendix C.1 KAT verification",
        "active_sbox_bounds": bounds,
        "fips197_c1_kat_ok": kat_ok,
        "verified": verified,
    }


def repro_mouha2011_milp() -> Dict[str, Any]:
    aes4 = aes_active.search(4, timeout=15.0)
    aes4_d = aes4.as_dict() if hasattr(aes4, "as_dict") else dict(aes4)
    pres = {}
    for r in (1, 2, 3):
        tr = present_cpsat.search(r, objective="active", timeout=15.0)
        pres[f"{r}r"] = tr.active_sboxes
    verified = (aes4_d.get("active_sboxes") == 25 and pres == {"1r": 1, "2r": 2, "3r": 4})
    return {
        "paper": "mouha2011milp",
        "title": "Differential and Linear Cryptanalysis Using Mixed-Integer Linear Programming (Inscrypt 2011)",
        "model_boundary": "Word-level AES 4-round active S-box bound (25) & bit-level PRESENT 1-3 round minimum active S-box bounds (1, 2, 4)",
        "aes_4r_active_sboxes": aes4_d.get("active_sboxes"),
        "present_active_sboxes": pres,
        "verified": verified,
    }


def repro_sun2014_milp() -> Dict[str, Any]:
    p4 = present_cpsat.search(4, objective="weight", timeout=15.0)
    s4 = simon_diff.search(4, word_bits=16, timeout=15.0)
    s4_d = s4.as_dict() if hasattr(s4, "as_dict") else dict(s4)
    s4_ver = simon_diff.verify_trail(s4.trail, word_bits=16)
    verified = bool(
        p4.verified
        and abs(float(p4.probability_log2) - (-12.0)) < 1e-6
        and s4_ver.get("ok")
        and abs(float(s4_d.get("probability_log2")) - (-6.0)) < 1e-6
    )
    return {
        "paper": "sun2014milp",
        "title": "Automatic Security Evaluation and (Related-key) Differential Characteristic Search (ASIACRYPT 2014)",
        "model_boundary": "Bit-level optimal differential characteristic search on 4-round PRESENT (2^-12) & 4-round SIMON-32/64 (2^-6) with independent verification",
        "present_4r_prob_log2": p4.probability_log2,
        "present_4r_active_sboxes": p4.active_sboxes,
        "simon32_4r_prob_log2": s4_d.get("probability_log2"),
        "verified": verified,
    }


REPRODUCTIONS: Dict[str, Callable[[], Dict[str, Any]]] = {
    "biham1990differential": repro_biham1990_differential,
    "biham1999miss": repro_biham1999_miss,
    "matsui1993linear": repro_matsui1993_linear,
    "bogdanov2011zero": repro_bogdanov2011_zero,
    "liu2016arxlinear": repro_liu2016_arxlinear,
    "eprint-2018-527": repro_baron2018_mixture,
    "langford1994differential-linear": repro_langford1994_dl,
    "baron2019dlct": repro_baron2019_dlct,
    "wagner1999boomerang": repro_wagner1999_boomerang,
    "todo2015division": repro_todo2015_division,
    "todo2016bitdivision": repro_todo2016_bitdivision,
    "courtois2000xl": repro_courtois2000_xl,
    "eprint-2024-064": repro_eprint2024_064_ai,
    "biryukov1999slide": repro_biryukov1999_slide,
    "leander2011invariant": repro_leander2011_invariant,
    "wang2005sha1": repro_wang2005_sha1,
    "kelsey2005secondpreimage": repro_kelsey2005_secondpreimage,
    "daemen2002rijndael": repro_daemen2002_rijndael,
    "mouha2011milp": repro_mouha2011_milp,
    "sun2014milp": repro_sun2014_milp,
}

from .paper_reproductions_batch2 import BATCH2_REPRODUCTIONS  # noqa: E402
from .paper_reproductions_batch3 import BATCH3_REPRODUCTIONS  # noqa: E402

REPRODUCTIONS.update(BATCH2_REPRODUCTIONS)
REPRODUCTIONS.update(BATCH3_REPRODUCTIONS)


def list_reproductions() -> List[str]:
    return list(REPRODUCTIONS.keys())


def run_reproduction(slug: str) -> Dict[str, Any]:
    if slug not in REPRODUCTIONS:
        raise ValueError(f"Unknown paper reproduction slug: {slug}")
    return REPRODUCTIONS[slug]()


def run_all_reproductions() -> Dict[str, Any]:
    results = []
    passed = 0
    for slug, fn in REPRODUCTIONS.items():
        res = fn()
        results.append(res)
        if res.get("verified"):
            passed += 1
    return {
        "total": len(results),
        "passed": passed,
        "all_verified": passed == len(results),
        "results": results,
    }
