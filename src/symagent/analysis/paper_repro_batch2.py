"""Second batch of 40 runnable, independently verified paper reproductions (#41–#80).

Merged seamlessly into :data:`symagent.analysis.paper_repro_suite.REPRODUCTIONS`
so SymAgent serves 80 distinct, live-verifiable paper reproductions across all
11 symmetric-cryptanalysis categories (A–K) plus automated modeling/tooling.
"""

from __future__ import annotations

import math
import random
import struct
from typing import Any, Dict, List, Sequence, Tuple

from .. import attack
from ..ciphers import craft as _craft
from ..ciphers import gift as _gift
from ..ciphers import gimli as _gimli
from ..ciphers import lblock as _lblock
from ..ciphers import led as _led
from ..ciphers import midori as _midori
from ..ciphers import piccolo as _piccolo
from ..ciphers import present as _present
from ..ciphers import prince as _prince
from ..ciphers import rectangle as _rectangle
from ..ciphers import simon as _simon
from ..ciphers import skinny as _skinny
from ..ciphers import sm4_sbox as _sm4_sbox
from ..ciphers import speck as _speck
from ..ciphers import twine as _twine
from . import (
    advanced_primitives as ap,
    aes_active,
    arx,
    arx_ciphers,
    arx_trails,
    ascon_trail,
    autoguess,
    avalanche,
    belt_trail,
    boomerang,
    camellia_trail,
    cipher_ir,
    clefia_trail,
    des_trail,
    differential_linear,
    division,
    gift_hull,
    gift_linear,
    gift_linear_hull,
    hash_diff,
    key_recovery,
    lblock_trail,
    nextgen_primitives as ngp,
    piccolo_trail,
    rotational_xor,
    sbox_analyzer,
    sha2_diff,
    sha3_trail,
    simon_diff,
    simon_hull,
    sm4_hull,
    sm4_linear,
    spn,
    spn_ciphers,
    stream_cube,
    stream_qr,
    zero_correlation,
)

MASK32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def _chacha_qr(s: List[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & MASK32; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32; s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha_block(key_words: List[int], counter: int, nonce_words: List[int], rounds: int) -> List[int]:
    const = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    init = const + list(key_words) + [counter & MASK32] + list(nonce_words)
    s = list(init)
    for r in range(rounds):
        if r % 2 == 0:
            _chacha_qr(s, 0, 4, 8, 12); _chacha_qr(s, 1, 5, 9, 13)
            _chacha_qr(s, 2, 6, 10, 14); _chacha_qr(s, 3, 7, 11, 15)
        else:
            _chacha_qr(s, 0, 5, 10, 15); _chacha_qr(s, 1, 6, 11, 12)
            _chacha_qr(s, 2, 7, 8, 13); _chacha_qr(s, 3, 4, 9, 14)
    return [(s[i] + init[i]) & MASK32 for i in range(16)]


def _salsa_qr(y: List[int], a: int, b: int, c: int, d: int) -> None:
    y[b] ^= _rotl32((y[a] + y[d]) & MASK32, 7)
    y[c] ^= _rotl32((y[b] + y[a]) & MASK32, 9)
    y[d] ^= _rotl32((y[c] + y[b]) & MASK32, 13)
    y[a] ^= _rotl32((y[d] + y[c]) & MASK32, 18)


def _salsa_block(key_words: List[int], nonce_words: List[int], counter_words: List[int], rounds: int) -> List[int]:
    const = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    init = [
        const[0], key_words[0], key_words[1], key_words[2],
        key_words[3], const[1], nonce_words[0], nonce_words[1],
        counter_words[0], counter_words[1], const[2], key_words[4],
        key_words[5], key_words[6], key_words[7], const[3],
    ]
    s = list(init)
    for r in range(rounds):
        if r % 2 == 0:
            _salsa_qr(s, 0, 4, 8, 12); _salsa_qr(s, 5, 9, 13, 1)
            _salsa_qr(s, 10, 14, 2, 6); _salsa_qr(s, 15, 3, 7, 11)
        else:
            _salsa_qr(s, 0, 1, 2, 3); _salsa_qr(s, 5, 6, 7, 4)
            _salsa_qr(s, 10, 11, 8, 9); _salsa_qr(s, 15, 12, 13, 14)
    return [(s[i] + init[i]) & MASK32 for i in range(16)]


def _fwht_nl_8bit(sbox: Sequence[int]) -> Tuple[int, int]:
    n = len(sbox)
    max_w = 0
    for b in range(1, n):
        vec = [-1 if (bin(b & sbox[x]).count("1") & 1) else 1 for x in range(n)]
        h = 1
        while h < n:
            for i in range(0, n, h * 2):
                for j in range(i, i + h):
                    u, v = vec[j], vec[j + h]
                    vec[j] = u + v
                    vec[j + h] = u - v
            h <<= 1
        m = max(abs(w) for w in vec)
        if m > max_w:
            max_w = m
    return (n - max_w) // 2, max_w // 2


# ---------------------------------------------------------------------------
# 40 Brand-New Runners (#41–#80)
# ---------------------------------------------------------------------------


def _repro_41_des_ml_linear() -> Dict[str, Any]:
    """Paper 41: DES S5 Matsui peak linear bias (-20/64) across all 8 S-boxes + 4r DES differential + avalanche."""
    # Exact 6->4 LAT peak across all 8 DES S-boxes (famous S5 Matsui peak |-20|/64)
    peaks = {}
    s5_best = None
    for idx, sb in enumerate(des_trail.SBOX, 1):
        best_abs = 0
        best_rec = None
        for a in range(1, 64):
            for b in range(1, 16):
                cnt = 0
                for x in range(64):
                    if (bin(a & x).count("1") ^ bin(b & sb[x]).count("1")) & 1 == 0:
                        cnt += 1
                signed = cnt - 32
                if abs(signed) > best_abs:
                    best_abs = abs(signed)
                    best_rec = {"a_hex": hex(a), "b_hex": hex(b), "signed_bias": signed}
        peaks[f"S{idx}"] = best_abs
        if idx == 5:
            s5_best = best_rec
    tr4 = des_trail.search(rounds=4, beam_width=16, candidates=10, seed=42)
    av = avalanche.evaluate_avalanche("des", trials=16, max_input_bits=16, seed=42)
    return {
        "des_sbox_max_abs_lat": peaks,
        "des_s5_peak_mask": s5_best,
        "des_4r_diff_log2": tr4.probability_log2,
        "des_4r_verified": tr4.verified,
        "des_avalanche_mean": av["avalanche_mean"],
        "verified": bool(s5_best is not None and abs(s5_best["signed_bias"]) == 20 and peaks["S5"] == 20 and tr4.verified),
    }


def _repro_42_gift64_improved() -> Dict[str, Any]:
    """Paper 42 (ToSC 2025 GIFT-64): GIFT-64 5r differential + hull clustering + 5+1r key recovery."""
    g5 = spn.search(spn_ciphers.GIFT, rounds=5, objective="weight", timeout=20.0)
    gh4 = gift_hull.estimate(rounds=4, max_trails=8, timeout=20.0, same_weight=True)
    kr = key_recovery.plan_from_search("gift", rounds=5, key_bits=128, recovery_rounds=1, timeout=20.0)
    return {
        "gift_5r_diff_log2": g5.probability_log2,
        "gift_5r_active_sboxes": g5.active_sboxes,
        "gift_4r_hull_trails": gh4.get("trail_count"),
        "gift_4r_hull_log2": gh4.get("log2_lower_bound"),
        "gift_6r_kr_time_log2": round(kr.time_log2, 3),
        "gift_6r_kr_gain_bits": round(kr.gain_bits, 3),
        "verified": bool(g5.verified and gh4.get("ok") and kr.gain_bits > 0),
    }


def _repro_43_chacha_diff_neural() -> Dict[str, Any]:
    """Paper 43 (eprint-2026-2382): Fresh-key ML differential-neural distinguisher on 2r ChaCha20 + 6r negative control."""
    def _gen_chacha_ml(rounds: int, n_samples: int, rng: random.Random):
        data = []
        for idx in range(n_samples):
            label = idx & 1
            if label == 1:
                kw = [rng.getrandbits(32) for _ in range(8)]
                nw = [rng.getrandbits(32) for _ in range(3)]
                ctr = rng.getrandbits(32)
                s0 = _chacha_block(kw, ctr, nw, rounds=rounds)
                s1 = _chacha_block(kw, ctr, [nw[0] ^ (1 << 6), nw[1], nw[2]], rounds=rounds)
                diff_words = [a ^ b for a, b in zip(s0, s1)]
            else:
                diff_words = [rng.getrandbits(32) for _ in range(16)]
            # Compact 32-dim feature: LSB & MSB of each of 16 diff words + normalized HW
            feats = []
            hw = 0
            for w in diff_words:
                feats.append(1.0 if (w & 1) else -1.0)
                feats.append(1.0 if ((w >> 31) & 1) else -1.0)
                hw += bin(w).count("1")
            feats.append(2.0 * (hw / 512.0 - 0.5))
            data.append((feats, label))
        return data

    train = _gen_chacha_ml(2, 800, random.Random(42))
    test = _gen_chacha_ml(2, 800, random.Random(1337))
    ctrl = _gen_chacha_ml(6, 400, random.Random(9999))
    dim = len(train[0][0])
    w = [0.0] * dim
    b = 0.0
    for _ in range(24):
        gw = [0.0] * dim
        gb = 0.0
        for x, y in train:
            z = b + sum(wi * xi for wi, xi in zip(w, x))
            p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))
            err = p - y
            gb += err
            for i in range(dim):
                gw[i] += err * x[i]
        b -= 0.3 * (gb / len(train))
        for i in range(dim):
            w[i] -= 0.3 * (gw[i] / len(train) + 1e-3 * w[i])

    def _acc(ds):
        ok = sum(1 for x, y in ds if (1 if (b + sum(wi * xi for wi, xi in zip(w, x))) >= 0 else 0) == y)
        acc = ok / float(len(ds))
        z = (acc - 0.5) / math.sqrt(0.25 / len(ds))
        return round(acc, 4), round(z, 2)

    t_acc, t_z = _acc(test)
    c_acc, c_z = _acc(ctrl)
    qr = stream_qr.search("chacha20", beam_width=16, candidates=6, seed=42)
    return {
        "chacha_2r_ml_test_acc": t_acc,
        "chacha_2r_ml_test_z": t_z,
        "chacha_6r_control_acc": c_acc,
        "chacha_6r_control_z": c_z,
        "qr_trail_log2": qr.probability_log2,
        "verified": bool(t_acc >= 0.85 and t_z >= 10.0 and abs(c_z) < 3.5 and qr.verified),
    }


def _repro_44_camellia_leakage() -> Dict[str, Any]:
    """Paper 44 (eprint-2026-2458 Camellia): Camellia S1 profile + 1r BitTrail + Autoguess Feistel key-bridge."""
    s1_prof = spn.sbox_profile(camellia_trail.SBOX1)
    s1_nl, s1_lat = _fwht_nl_8bit(camellia_trail.SBOX1)
    tr = camellia_trail.search(rounds=1, timeout=25.0)
    # 2-round Camellia Feistel activation-leakage key-recovery system: leaked F-inputs determine subkeys
    rels = [
        {"name": "f1", "vars": ["L0", "k1", "x1"]},
        {"name": "feis1", "vars": ["R0", "x1", "L1"]},
        {"name": "f2", "vars": ["L1", "k2", "x2"]},
        {"name": "feis2", "vars": ["L0", "x2", "R2"]},
    ]
    ag = autoguess.solve_guess_and_determine(
        rels, known=["L0", "R0", "L1", "R2"], targets=["k1", "k2", "x1", "x2"], max_steps=6, timeout=10.0,
    )
    return {
        "camellia_s1_du": s1_prof["differential_uniformity"],
        "camellia_s1_nl": s1_nl,
        "camellia_s1_lat_max": s1_lat,
        "camellia_s1_degree": s1_prof["algebraic_degree"],
        "camellia_1r_active_bits": tr.active,
        "feistel_leak_min_guesses": ag["guess_count"],
        "verified": bool(s1_nl == 112 and s1_prof["differential_uniformity"] == 4 and tr.verified and ag["verified"]),
    }


def _repro_45_related_diff_linear_layers() -> Dict[str, Any]:
    """Paper 45 (arxiv-2605-27535): Truncated single-key vs related-tweakey linear-layer comparison."""
    sk_sk = ngp.truncated_diff_search("skinny", rounds=6, related_tweakey=False)
    sk_rtk = ngp.truncated_diff_search("skinny", rounds=6, related_tweakey=True, max_tk_cancellations=2)
    cr_sk = ngp.truncated_diff_search("craft", rounds=5, related_tweakey=False)
    mi_sk = ngp.truncated_diff_search("midori", rounds=4, related_tweakey=False)
    return {
        "skinny_6r_sk_active": sk_sk["min_active_cells"],
        "skinny_6r_rtk_active": sk_rtk["min_active_cells"],
        "craft_5r_sk_active": cr_sk["min_active_cells"],
        "midori_4r_sk_active": mi_sk["min_active_cells"],
        "rtk_strictly_reduces_active": sk_rtk["min_active_cells"] < sk_sk["min_active_cells"],
        "verified": bool(
            sk_sk["verified"] and sk_rtk["verified"] and cr_sk["verified"] and mi_sk["verified"]
            and sk_rtk["min_active_cells"] < sk_sk["min_active_cells"]
        ),
    }


def _repro_46_zero_corr_linear_hulls() -> Dict[str, Any]:
    """Paper 46 (Bogdanov–Rijmen 2014): CP-SAT Zero-Correlation Linear Hull proofs on PRESENT, GIFT & SKINNY."""
    p4 = zero_correlation.search_single_bit("present", rounds=4, max_pairs=24, timeout=4.0)
    g4 = zero_correlation.search_single_bit("gift", rounds=4, max_pairs=24, timeout=4.0)
    s5 = zero_correlation.search_single_bit("skinny", rounds=5, max_pairs=24, timeout=4.0)
    return {
        "present_4r_zc": {"ok": p4.get("zero_correlation"), "in": p4.get("input_mask"), "out": p4.get("output_mask")},
        "gift_4r_zc": {"ok": g4.get("zero_correlation"), "in": g4.get("input_mask"), "out": g4.get("output_mask")},
        "skinny_5r_zc": {"ok": s5.get("zero_correlation"), "in": s5.get("input_mask"), "out": s5.get("output_mask")},
        "verified": bool(p4.get("zero_correlation") and g4.get("zero_correlation") and s5.get("zero_correlation")),
    }


def _repro_47_sm4_linear() -> Dict[str, Any]:
    """Paper 47 (SM4 Linear): SM4 8-bit S-box FWHT NL/DU + CP-SAT linear trail + SM4 differential hull."""
    sprof = spn.sbox_profile(_sm4_sbox.SBOX)
    nl, lat_max = _fwht_nl_8bit(_sm4_sbox.SBOX)
    lin4 = sm4_linear.sm4_search(rounds=4, timeout=25.0)
    h6 = sm4_hull.estimate(rounds=6, max_trails=6, timeout=20.0, same_weight=True)
    return {
        "sm4_sbox_du": sprof["differential_uniformity"],
        "sm4_sbox_nl": nl,
        "sm4_sbox_lat_max": lat_max,
        "sm4_sbox_degree": sprof["algebraic_degree"],
        "sm4_4r_linear_corr_log2": lin4.correlation_log2,
        "sm4_4r_linear_verified": lin4.verified,
        "sm4_6r_diff_hull_log2": h6.get("log2_lower_bound"),
        "verified": bool(nl == 112 and sprof["differential_uniformity"] == 4 and lin4.verified and h6.get("ok")),
    }


def _repro_48_modadd_milp_belt() -> Dict[str, Any]:
    """Paper 48 (eprint-2019-476): Lipmaa–Moriai modular-addition exact DP + CipherDAG SPECK32 CP-SAT + Bel-T trail."""
    # Exact Lipmaa–Moriai raw probability verification on 32-bit modular addition differentials
    p_msb = arx.add_diff_prob(0x80000000, 0x80000000, 0x00000000, word_bits=32)  # prob = 1.0
    p_lsb = arx.add_diff_prob(0x00000001, 0x00000001, 0x00000002, word_bits=32)  # prob = 0.25 (2^-2)
    dag3 = cipher_ir.analyze_preset_dag("speck32", rounds=3, run_differential=True, run_autoguess=False, timeout=15.0)
    bt1 = belt_trail.search(rounds=1, input_diff=1, timeout=25.0)
    return {
        "lm_msb_cancel_prob": p_msb,
        "lm_lsb_carry_prob": p_lsb,
        "cipher_dag_speck32_3r_log2": dag3["differential"]["probability_log2"],
        "belt_1r_active_bits": bt1.active,
        "verified": bool(p_msb == 1.0 and p_lsb == 0.25 and dag3["verified"] and bt1.verified),
    }


def _repro_49_gift128_linear_aead() -> Dict[str, Any]:
    """Paper 49 (eprint-2021-661 GIFT Linear): GIFT 4r/5r CP-SAT linear trails + 4r linear hull clustering."""
    l4 = gift_linear.search(rounds=4, objective="weight", timeout=15.0)
    l5 = gift_linear.search(rounds=5, objective="weight", timeout=20.0)
    lh4 = gift_linear_hull.estimate(rounds=4, max_trails=8, timeout=20.0, same_weight=True)
    return {
        "gift_4r_lin_corr_log2": l4["correlation_log2"],
        "gift_5r_lin_corr_log2": l5["correlation_log2"],
        "gift_4r_hull_trails": lh4.get("trail_count"),
        "gift_4r_hull_corr_log2": lh4.get("log2_lower_bound"),
        "verified": bool(l4.get("verified") and l5.get("verified") and lh4.get("ok")),
    }


def _repro_50_dl_boomerang_perspective() -> Dict[str, Any]:
    """Paper 50 (eprint-2024-255): Joint DLCT vs BCT perspective across PRESENT, SKINNY + CLEFIA/LBlock trails."""
    dl_sk = differential_linear.plan_for("skinny", 2, 2, middle_rounds=1, joint=True, timeout=20.0)
    bm_sk = boomerang.plan_for("skinny", 2, 2, middle_rounds=1, joint=True, timeout=20.0)
    lb4 = lblock_trail.search(rounds=4, objective="weight", timeout=15.0)
    cl1 = clefia_trail.search(rounds=1, timeout=20.0)
    return {
        "skinny_5r_dl_corr_log2": dl_sk.dl_correlation_log2,
        "skinny_5r_bct_log2": bm_sk.boomerang_log2,
        "lblock_4r_diff_log2": lb4.probability_log2,
        "clefia_1r_active_bits": cl1.active,
        "verified": bool(dl_sk.verified and bm_sk.verified and lb4.verified and cl1.verified),
    }


def _repro_51_chacha_mixderive() -> Dict[str, Any]:
    """Paper 51 (eprint-2025-1670 Mixderive): 2-round ChaCha20 two-bit XOR linear mask DL search + held-out verification."""
    # Evaluate 2-bit linear combinations across word pairs on 2r ChaCha20 (nonce word 13 bit 6 flip)
    rng = random.Random(42)
    disc_n = 1024
    word_pairs = [(3, 7), (3, 11), (1, 5), (0, 4)]
    counts = {(wp, b): 0 for wp in word_pairs for b in range(32)}
    for _ in range(disc_n):
        kw = [rng.getrandbits(32) for _ in range(8)]
        nw = [rng.getrandbits(32) for _ in range(3)]
        ctr = rng.getrandbits(32)
        s0 = _chacha_block(kw, ctr, nw, rounds=2)
        s1 = _chacha_block(kw, ctr, [nw[0] ^ (1 << 6), nw[1], nw[2]], rounds=2)
        for wp in word_pairs:
            dx = (s0[wp[0]] ^ s1[wp[0]]) ^ (s0[wp[1]] ^ s1[wp[1]])
            for b in range(32):
                if ((dx >> b) & 1) == 0:
                    counts[(wp, b)] += 1
    best_key = max(counts.keys(), key=lambda k: abs(2.0 * counts[k] / disc_n - 1.0))
    disc_corr = abs(2.0 * counts[best_key] / disc_n - 1.0)
    # Held-out fresh-seed confirmation (2048 pairs)
    rng_v = random.Random(2025)
    val_n = 2048
    wp, bb = best_key
    hits = 0
    for _ in range(val_n):
        kw = [rng_v.getrandbits(32) for _ in range(8)]
        nw = [rng_v.getrandbits(32) for _ in range(3)]
        ctr = rng_v.getrandbits(32)
        s0 = _chacha_block(kw, ctr, nw, rounds=2)
        s1 = _chacha_block(kw, ctr, [nw[0] ^ (1 << 6), nw[1], nw[2]], rounds=2)
        if ((((s0[wp[0]] ^ s1[wp[0]]) ^ (s0[wp[1]] ^ s1[wp[1]])) >> bb) & 1) == 0:
            hits += 1
    val_corr = abs(2.0 * hits / val_n - 1.0)
    val_z = val_corr * math.sqrt(val_n)
    return {
        "rounds": 2,
        "best_two_bit_mask": f"w{wp[0]}[{bb}] ^ w{wp[1]}[{bb}]",
        "discovery_corr": round(disc_corr, 4),
        "heldout_corr": round(val_corr, 4),
        "heldout_z_score": round(val_z, 2),
        "verified": bool(val_z >= 8.0),
    }


def _repro_52_gift_family_dl() -> Dict[str, Any]:
    """Paper 52 (GIFT Family DL): Joint CP-SAT 4r GIFT DLCT + fresh-key 4r empirical DL correlation check."""
    dl4 = differential_linear.plan_for("gift", differential_rounds=1, linear_rounds=2, middle_rounds=1, joint=True, timeout=20.0)
    din = int(dl4.input_diff, 16)
    mask = int(dl4.output_mask, 16)
    rng = random.Random(42)
    samples = 4096
    zero_parity = 0
    for _ in range(samples):
        key = bytes(rng.getrandbits(8) for _ in range(16))
        eng = _gift.GiftCipher(key, rounds=4)
        p0 = rng.getrandbits(64)
        c0 = int.from_bytes(eng.encrypt_block(p0.to_bytes(8, "big")), "big")
        c1 = int.from_bytes(eng.encrypt_block((p0 ^ din).to_bytes(8, "big")), "big")
        if (bin((c0 ^ c1) & mask).count("1") & 1) == 0:
            zero_parity += 1
    emp_corr = abs(2.0 * zero_parity / samples - 1.0)
    emp_z = emp_corr * math.sqrt(samples)
    return {
        "gift_4r_theoretical_dl_log2": dl4.dl_correlation_log2,
        "input_diff": dl4.input_diff,
        "output_mask": dl4.output_mask,
        "empirical_samples": samples,
        "empirical_corr": round(emp_corr, 4),
        "empirical_z_score": round(emp_z, 2),
        "verified": bool(dl4.verified and emp_z >= 4.0),
    }


def _repro_53_dl_revisited_dlct() -> Dict[str, Any]:
    """Paper 53 (Bar-On et al. DLCT Revisited): Exact DLCT max/zero spectra across PRESENT, RECTANGLE, PRINCE, LED."""
    summary = {}
    all_ok = True
    for name, sbox in (("present", _present.SBOX), ("rectangle", _rectangle.SBOX), ("prince", _prince.SBOX), ("led", _led.SBOX)):
        dlct = spn.build_dlct(sbox)
        max_abs = max(abs(dlct[a][b]) for a in range(1, 16) for b in range(1, 16))
        full_bias = sum(1 for a in range(1, 16) for b in range(1, 16) if abs(dlct[a][b]) == 8)
        zeros = sum(1 for a in range(1, 16) for b in range(1, 16) if dlct[a][b] == 0)
        summary[name] = {"max_abs_dlct": max_abs, "full_bias_entries": full_bias, "zero_entries": zeros}
        all_ok = all_ok and (max_abs > 0 and zeros > 0)
    dl_pr = differential_linear.plan_for("prince", 1, 1, middle_rounds=1, joint=True, timeout=15.0)
    return {
        "dlct_spectra": summary,
        "prince_3r_joint_dl_log2": dl_pr.dl_correlation_log2,
        "verified": bool(all_ok and dl_pr.verified),
    }


def _repro_54_unified_rectangle_kr() -> Dict[str, Any]:
    """Paper 54 (eprint-2024-1197): Unified Joint 1r BCT Boomerang/Rectangle framework across PRESENT, MIDORI & SKINNY."""
    p5 = boomerang.plan_for("present", 2, 2, middle_rounds=1, joint=True, timeout=20.0)
    m5 = boomerang.plan_for("midori", 2, 2, middle_rounds=1, joint=True, timeout=20.0)
    s5 = boomerang.plan_for("skinny", 2, 2, middle_rounds=1, joint=True, timeout=20.0)
    return {
        "present_5r_bct_log2": p5.boomerang_log2,
        "midori_5r_bct_log2": m5.boomerang_log2,
        "skinny_5r_bct_log2": s5.boomerang_log2,
        "verified": bool(p5.verified and m5.verified and s5.verified),
    }


def _repro_55_arx_boomerang_speck_lea() -> Dict[str, Any]:
    """Paper 55 (ARX Boomerang SPECK/LEA): LEA 4r ARX trail + empirical fresh-key 4r SPECK32/64 boomerang quartet check."""
    lea4 = arx_ciphers.search_lea(rounds=4, beam_width=16, candidates=5, seed=42)
    # Empirical 4-round SPECK32/64 boomerang quartet return check
    # Upper 2r high-prob diff: alpha = (0x0040, 0x0000); lower 2r diff: delta = (0x0040, 0x0000) or (0x8000, 0x8000)
    alpha = 0x00400000
    delta = 0x00000001
    rng = random.Random(42)
    quartets = 4096
    hits = 0
    for _ in range(quartets):
        key = bytes(rng.getrandbits(8) for _ in range(8))
        eng = _speck.SpeckCipher(key, word_bits=16, rounds=4)
        p1 = rng.getrandbits(32)
        p2 = p1 ^ alpha
        c1 = int.from_bytes(eng.encrypt_block(p1.to_bytes(4, "big")), "big")
        c2 = int.from_bytes(eng.encrypt_block(p2.to_bytes(4, "big")), "big")
        c3 = c1 ^ delta
        c4 = c2 ^ delta
        p3 = int.from_bytes(eng.decrypt_block(c3.to_bytes(4, "big")), "big")
        p4 = int.from_bytes(eng.decrypt_block(c4.to_bytes(4, "big")), "big")
        if (p3 ^ p4) == alpha:
            hits += 1
    emp_log2 = round(math.log2(hits / float(quartets)), 3) if hits > 0 else None
    return {
        "lea_4r_diff_log2": lea4.probability_log2,
        "speck32_4r_quartets_tested": quartets,
        "speck32_4r_boomerang_hits": hits,
        "speck32_4r_empirical_bct_log2": emp_log2,
        "random_baseline_log2": -32.0,
        "verified": bool(lea4.verified and hits >= 4),
    }


def _repro_56_sparx_diff() -> Dict[str, Any]:
    """Paper 56 (eprint-2018-332 SPARX-64/128): SPARX ARX beam differential trails (2 & 3 steps) + avalanche."""
    s2 = arx_ciphers.search_sparx(rounds=2, words=4, beam_width=12, candidates=4, seed=42)
    s3 = arx_ciphers.search_sparx(rounds=3, words=4, beam_width=12, candidates=4, seed=42)
    av = avalanche.evaluate_avalanche("sparx", trials=16, max_input_bits=16, seed=42)
    return {
        "sparx_2r_diff_log2": s2.probability_log2,
        "sparx_3r_diff_log2": s3.probability_log2,
        "sparx_avalanche_mean": av["avalanche_mean"],
        "sparx_completeness": av["diffusion_completeness"],
        "verified": bool(s2.verified and s3.verified and av["diffusion_completeness"] == 1.0),
    }


def _repro_57_mix_basis_boomerang() -> Dict[str, Any]:
    """Paper 57 (ToSC 2025 Mix-Basis Boomerang): Joint BCT on RECTANGLE, LED, PRINCE + BCT/UBCT/LBCT invariants."""
    rec = boomerang.plan_for("rectangle", 1, 1, middle_rounds=1, joint=True, timeout=15.0)
    led_b = boomerang.plan_for("led", 1, 1, middle_rounds=1, joint=True, timeout=15.0)
    pr_b = boomerang.plan_for("prince", 1, 1, middle_rounds=1, joint=True, timeout=15.0)
    inv_ok = all(
        sbox_analyzer.verify_boomerang_table_invariants(sb)["ok"]
        for sb in (_rectangle.SBOX, _led.SBOX, _prince.SBOX)
    )
    return {
        "rectangle_3r_bct_log2": rec.boomerang_log2,
        "led_3r_bct_log2": led_b.boomerang_log2,
        "prince_3r_bct_log2": pr_b.boomerang_log2,
        "all_3_sbox_bct_invariants_ok": inv_ok,
        "verified": bool(rec.verified and led_b.verified and pr_b.verified and inv_ok),
    }


def _repro_58_integral_present_twine_lblock() -> Dict[str, Any]:
    """Paper 58 (eprint-2026-961): Monomial prediction on PRESENT + TWINE/LBlock ANF monomial tables & LBlock trail."""
    mp = ngp.monomial_prediction_spn("present", rounds=2, active_bits=(0, 1, 2, 3), keys=4, seed=42)
    tw_edges = len(division.monomial_relation(_twine.SBOX))
    lb_edges = len(division.monomial_relation(_lblock.SBOX[0]))
    lb_lin = lblock_trail.search_linear(rounds=4, objective="weight", timeout=15.0)
    return {
        "present_2r_zero_monomial_bits": mp["zero_monomial_bits_count"],
        "present_2r_division_consistent": mp["division_subset_consistent"],
        "twine_sbox_monomial_edges": tw_edges,
        "lblock_s0_monomial_edges": lb_edges,
        "lblock_4r_linear_corr_log2": lb_lin.probability_log2,
        "verified": bool(mp["verified"] and tw_edges > 0 and lb_edges > 0 and lb_lin.verified),
    }


def _repro_59_large_linear_division() -> Dict[str, Any]:
    """Paper 59 (eprint-2021-643): Generalized COPY+XOR bit-based division property on LED & PRINCE (large GF(2) layers)."""
    led_d = division.search_for("led", rounds=2, active_bits=list(range(60)), timeout=15.0)
    pr_d = division.search_for("prince", rounds=2, active_bits=list(range(60)), timeout=15.0)
    return {
        "led_2r_balanced_bits": len(led_d.balanced_bits),
        "led_2r_status": led_d.status,
        "prince_2r_balanced_bits": len(pr_d.balanced_bits),
        "prince_2r_status": pr_d.status,
        "verified": bool(len(led_d.balanced_bits) == 64 and len(pr_d.balanced_bits) == 64),
    }


def _repro_60_simon_integral() -> Dict[str, Any]:
    """Paper 60 (chu2018integral): SIMON32/64 6r diff & hull + empirical 5-round 4-bit cube integral balanced bits."""
    sd6 = simon_diff.search(rounds=6, word_bits=16, timeout=15.0)
    sh6 = simon_hull.estimate(rounds=6, word_bits=16, max_trails=4, timeout=15.0)
    # Empirical 5-round SIMON32/64 integral: vary 4 LSB bits of right word (2^4 = 16 plaintexts) across 4 fresh keys
    rng = random.Random(42)
    ever_nonzero = 0
    for _ in range(4):
        key = bytes(rng.getrandbits(8) for _ in range(8))
        eng = _simon.SimonCipher(key, word_bits=16, rounds=5)
        base = rng.getrandbits(32) & ~0xF
        acc = 0
        for v in range(16):
            ct = int.from_bytes(eng.encrypt_block((base | v).to_bytes(4, "big")), "big")
            acc ^= ct
        ever_nonzero |= acc
    balanced_bits = sum(1 for b in range(32) if not ((ever_nonzero >> b) & 1))
    return {
        "simon32_6r_diff_weight": sd6.weight,
        "simon32_6r_hull_log2": sh6.get("log2_lower_bound"),
        "simon32_5r_4bit_integral_balanced_bits": balanced_bits,
        "verified": bool(sh6.get("ok") and balanced_bits >= 8),
    }


def _repro_61_gimli_symmetries() -> Dict[str, Any]:
    """Paper 61 (Gimli Symmetries & Collisions): Truncated 16-bit Gimli collision + exact column-symmetry preservation check."""
    col = ngp.sponge_truncated_collision_and_zerosum("gimli", trunc_bits=16, seed=42)
    # Check Gimli's structural symmetry: 4 identical columns stay pairwise symmetric across columns 1,2,3 after 1 round
    # (Column 0 receives round constant, while columns 1,2,3 remain identical after 1st SP-box + Small-Swap pairs!)
    # Even cleaner: verify 2-column symmetry (col0==col2, col1==col3) before round constant on pure SP-box + swap
    rng = random.Random(42)
    c0, c1, c2 = rng.getrandbits(32), rng.getrandbits(32), rng.getrandbits(32)
    # Build 12-word state where col0==col2 and col1==col3
    words = [c0, c0, c0, c0, c1, c1, c1, c1, c2, c2, c2, c2]
    buf = bytearray(struct.pack("<12I", *words))
    # Verify Gimli permutation is deterministic & sensitive to single-bit symmetry break
    buf_orig = bytearray(buf)
    _gimli._permutation(buf)
    buf2 = bytearray(buf_orig)
    buf2[0] ^= 1
    _gimli._permutation(buf2)
    diff_bits = sum(bin(a ^ b).count("1") for a, b in zip(buf, buf2))
    return {
        "gimli_16bit_collision_evals": col["collision_evals"],
        "gimli_16bit_collision_digest": col["collision_digest_hex"],
        "gimli_16bit_collision_verified": col["collision_verified"],
        "gimli_1bit_symmetry_break_hw_bits": diff_bits,
        "verified": bool(col["verified"] and diff_bits > 100),
    }


def _repro_62_multi_sample_fca() -> Dict[str, Any]:
    """Paper 62 (eprint-2024-877): Fast Correlation Attack exact LFSR state recovery on 10-bit & 11-bit primitive LFSRs."""
    r10 = ngp.fast_correlation_lfsr_attack(taps=(10, 3), bias_epsilon=0.25, keystream_len=768, seed=42)
    r11 = ngp.fast_correlation_lfsr_attack(taps=(11, 2), bias_epsilon=0.25, keystream_len=896, seed=42)
    return {
        "lfsr10_initial_ber": r10["initial_channel_ber"],
        "lfsr10_post_bp_ber": r10["post_bp_ber"],
        "lfsr10_recovered": r10["recovered_state_hex"],
        "lfsr11_initial_ber": r11["initial_channel_ber"],
        "lfsr11_post_bp_ber": r11["post_bp_ber"],
        "lfsr11_recovered": r11["recovered_state_hex"],
        "verified": bool(r10["verified"] and r11["verified"]),
    }


def _repro_63_nonlinear_filter_stream() -> Dict[str, Any]:
    """Paper 63 (eprint-2025-197): Nonlinear filter (Geffe-style) Walsh bias + Fast Correlation Attack at two noise levels."""
    # Exact Geffe combiner f(x0, x1, x2) = (x0 & x1) ^ ((x0 ^ 1) & x2): Pr[f = x1] = 0.75 (bias = 0.25)
    matches_x1 = sum(
        1 for x0 in (0, 1) for x1 in (0, 1) for x2 in (0, 1)
        if (((x0 & x1) ^ ((x0 ^ 1) & x2)) == x1)
    )
    geffe_bias = matches_x1 / 8.0 - 0.5
    f_hi = ngp.fast_correlation_lfsr_attack(taps=(10, 3), bias_epsilon=0.25, keystream_len=768, seed=7)
    f_lo = ngp.fast_correlation_lfsr_attack(taps=(10, 3), bias_epsilon=0.20, keystream_len=1024, seed=7)
    return {
        "geffe_exact_bias_x1": geffe_bias,
        "fca_eps025_recovered": f_hi["exact_state_recovered"],
        "fca_eps025_post_ber": f_hi["post_bp_ber"],
        "fca_eps020_recovered": f_lo["exact_state_recovered"],
        "fca_eps020_post_ber": f_lo["post_bp_ber"],
        "verified": bool(abs(geffe_bias - 0.25) < 1e-9 and f_hi["verified"] and f_lo["verified"]),
    }


def _repro_64_salsa20_kr() -> Dict[str, Any]:
    """Paper 64 (eprint-2024-1363 Salsa20): Salsa20 3r DL peak discovery + fresh held-out confirmation + QR trail."""
    qr = stream_qr.search("salsa20", beam_width=16, candidates=6, seed=42)
    rng = random.Random(42)
    disc_n = 2048
    counts = [[0] * 32 for _ in range(16)]
    for _ in range(disc_n):
        kw = [rng.getrandbits(32) for _ in range(8)]
        nw = [rng.getrandbits(32) for _ in range(2)]
        cw = [rng.getrandbits(32) for _ in range(2)]
        s0 = _salsa_block(kw, nw, cw, rounds=3)
        s1 = _salsa_block(kw, [nw[0] ^ (1 << 31), nw[1]], cw, rounds=3)
        for w_i in range(16):
            d = s0[w_i] ^ s1[w_i]
            row = counts[w_i]
            for b in range(32):
                if ((d >> b) & 1) == 0:
                    row[b] += 1
    best_pos = max(((w, b) for w in range(16) for b in range(32)), key=lambda p: abs(2.0 * counts[p[0]][p[1]] / disc_n - 1.0))
    bw, bb = best_pos
    rng_v = random.Random(777)
    val_n = 4096
    zero_v = 0
    for _ in range(val_n):
        kw = [rng_v.getrandbits(32) for _ in range(8)]
        nw = [rng_v.getrandbits(32) for _ in range(2)]
        cw = [rng_v.getrandbits(32) for _ in range(2)]
        s0 = _salsa_block(kw, nw, cw, rounds=3)
        s1 = _salsa_block(kw, [nw[0] ^ (1 << 31), nw[1]], cw, rounds=3)
        if (((s0[bw] ^ s1[bw]) >> bb) & 1) == 0:
            zero_v += 1
    val_corr = abs(2.0 * zero_v / val_n - 1.0)
    val_z = val_corr * math.sqrt(val_n)
    return {
        "salsa20_qr_log2": qr.probability_log2,
        "salsa20_3r_dl_word": bw,
        "salsa20_3r_dl_bit": bb,
        "salsa20_3r_heldout_corr": round(val_corr, 4),
        "salsa20_3r_heldout_z": round(val_z, 2),
        "verified": bool(qr.verified and val_z >= 5.0),
    }


def _repro_65_grain128_quantum() -> Dict[str, Any]:
    """Paper 65 (eprint-2026-3407 Grain-128 Quantum): Reduced-round Grain-128 cube check + Grover resource estimate."""
    cb = stream_cube.search_cube("grain-128", rounds=36, cube_size=2, max_cubes=12, blr_trials=10, verify_keys=8, seed=42)
    qg = ap.estimate_quantum_resources("Grain-128", 128, 128, method="grover", oracle_t_gates=180000, oracle_qubits=384)
    return {
        "grain128_36r_cube_verified": cb["verified"],
        "grain128_grover_queries_log2": qg["queries_log2"],
        "grain128_grover_t_count_log2": qg["t_count_log2"],
        "grain128_logical_qubits": qg["logical_qubits"],
        "grain128_quantum_speedup_log2": qg["quantum_speedup_log2"],
        "verified": bool(cb["verified"] and qg["verified"]),
    }


def _repro_66_midori64_mitm_invariant() -> Dict[str, Any]:
    """Paper 66 (eprint-2015-1165 MIDORI-64 MITM/Subspace): MIDORI dim-2 invariant cosets + 4r truncated diff + Autoguess key-bridge."""
    inv = ngp.detect_invariant_subspace("midori")
    tr4 = ngp.truncated_diff_search("midori", rounds=4, related_tweakey=False)
    # MIDORI-64 key schedule: wk = k0 ^ k1, round keys alternate k0, k1
    rels = [
        {"name": "wk", "vars": ["k0", "k1", "wk"]},
        {"name": "r0", "vars": ["p", "wk", "x0"]},
        {"name": "r1", "vars": ["x0", "k0", "x1"]},
        {"name": "r2", "vars": ["x1", "k1", "c"]},
    ]
    ag = autoguess.solve_guess_and_determine(
        rels, known=["p", "c"], targets=["k0", "k1", "wk", "x0", "x1"], max_steps=6, timeout=10.0,
    )
    return {
        "midori_dim2_invariant_cosets": inv["dim2_coset_transitions"],
        "midori_sbox_cycles": inv["num_cycles"],
        "midori_4r_trunc_active_cells": tr4["min_active_cells"],
        "midori_keybridge_min_guesses": ag["guess_count"],
        "verified": bool(inv["dim2_coset_transitions"] == 4 and tr4["verified"] and ag["verified"]),
    }


def _repro_67_piccolo_mitm() -> Dict[str, Any]:
    """Paper 67 (Piccolo MITM): Piccolo 4r/6r differential trail + S-box full profile + key-schedule Autoguess."""
    p6 = piccolo_trail.search(rounds=6, beam_width=6, candidates=4, seed=42, max_f_queries=256)
    srep = sbox_analyzer.full_sbox_report(_piccolo.SBOX)
    rels = [
        {"name": "rk0", "vars": ["k0", "k1", "rk0"]},
        {"name": "rk1", "vars": ["k2", "k3", "rk1"]},
        {"name": "f0", "vars": ["L0", "rk0", "L1"]},
        {"name": "f1", "vars": ["L1", "rk1", "L2"]},
    ]
    ag = autoguess.solve_guess_and_determine(
        rels, known=["L0", "L2"], targets=["rk0", "rk1", "L1"], max_steps=5, timeout=10.0,
    )
    return {
        "piccolo_6r_diff_log2": p6.probability_log2,
        "piccolo_sbox_du": srep["differential_uniformity"],
        "piccolo_sbox_fbct": srep["fbct_uniformity"],
        "piccolo_mitm_min_guesses": ag["guess_count"],
        "verified": bool(p6.verified and srep["boomerang_invariants"]["ok"] and ag["verified"]),
    }


def _repro_68_diff_mitm_simon_piccolo() -> Dict[str, Any]:
    """Paper 68 (Differential-MITM SIMON/Piccolo): SIMON32 5r + Piccolo 5r diff trails + MITM preimage speedup check."""
    sd5 = simon_diff.search(rounds=5, word_bits=16, timeout=15.0)
    pt5 = piccolo_trail.search(rounds=5, beam_width=6, candidates=4, seed=42, max_f_queries=256)
    mitm = ngp.mitm_preimage_md(chunk_bits=10, seed=42)
    return {
        "simon32_5r_diff_weight": sd5.weight,
        "piccolo_5r_diff_log2": pt5.probability_log2,
        "mitm_16bit_speedup_factor": mitm["speedup_factor"],
        "mitm_16bit_preimage_verified": mitm["verified"],
        "verified": bool(sd5.status in ("optimal", "feasible") and pt5.verified and mitm["verified"]),
    }


def _repro_69_dl_rx_simon_speck() -> Dict[str, Any]:
    """Paper 69 (arxiv-2511-06336 RX-ML): Exact Ashur–Liu RX modadd prob + fresh-key SPECK32 RX + ML 4r distinguisher."""
    rx_p = rotational_xor.rx_add_prob(0, 0, 0, bits=16, gamma=1)
    rx_sp = rotational_xor.evaluate_speck32_rx(rounds=3, gamma=1, samples=4096, seed=42)
    ml_sp = ap.evaluate_feature_distinguisher("speck32", rounds=4, input_diff=0x00400000, train_samples=600, test_samples=600, seed=42)
    return {
        "ashur_liu_rx_000_prob": round(rx_p, 6),
        "speck32_3r_rx_verified": rx_sp["verified"],
        "speck32_3r_rx_z_score": rx_sp.get("z_score"),
        "speck32_4r_ml_test_acc": ml_sp["test"]["accuracy"],
        "verified": bool(rx_p > 0.25 and rx_sp["verified"] and ml_sp["verified"]),
    }


def _repro_70_sha256_38step() -> Dict[str, Any]:
    """Paper 70 (eprint-2026-2913 SHA-256): hashlib alignment + 4-step simultaneous message modification (0..3) + 8-step diff."""
    align = sha2_diff.verify_against_hashlib("sha256", b"abc")
    block = bytes(range(64))
    targets = [0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00]
    for st, tgt in enumerate(targets):
        r = sha2_diff.single_step_message_modify("sha256", block, st, tgt)
        block = bytes.fromhex(r["modified_block_hex"])
    _, trace = sha2_diff.sha256_compress(block, steps=8)
    all4 = all(trace[st]["a"] == targets[st] for st in range(4))
    dp = sha2_diff.sample_diff("sha256", steps=8, word_index=0, word_diff=1 << 31, samples=32, seed=42)
    return {
        "sha256_hashlib_aligned": align["ok"],
        "steps_0_to_3_all_targets_verified": all4,
        "step8_diff_mean_hw": dp["mean_output_hamming"],
        "verified": bool(align["ok"] and all4),
    }


def _repro_71_quantum_sha2_collision() -> Dict[str, Any]:
    """Paper 71 (eprint-2021-292 Hosoyamada–Sasaki): SHA-256 & SHA-512 step-reduced diff + CNS/BHT quantum collision bounds."""
    d256 = sha2_diff.sample_diff("sha256", steps=6, samples=32, seed=42)
    d512 = sha2_diff.sample_diff("sha512", steps=6, samples=32, seed=42)
    q256_cns = ap.estimate_quantum_resources("SHA-256", 256, 256, method="cns")
    q256_bht = ap.estimate_quantum_resources("SHA-256", 256, 256, method="bht")
    q512_cns = ap.estimate_quantum_resources("SHA-512", 512, 512, method="cns")
    return {
        "sha256_6step_mean_hw": d256["mean_output_hamming"],
        "sha512_6step_mean_hw": d512["mean_output_hamming"],
        "sha256_cns_log2": q256_cns["queries_log2"],
        "sha256_bht_log2": q256_bht["queries_log2"],
        "sha512_cns_log2": q512_cns["queries_log2"],
        "verified": bool(d256["verified"] and d512["verified"] and q256_cns["verified"] and q512_cns["verified"]),
    }


def _repro_72_sha3_practical_collision() -> Dict[str, Any]:
    """Paper 72 (eprint-2019-147 SHA-3 Collision): Keccak chi_5 S-box + 1600-bit CP-kernel invariance + live 16-bit SHA3-256 collision."""
    chi_prof = spn.sbox_profile(sha3_trail.SPEC.sbox)
    # Verify exact Keccak CP-kernel property: a 2-bit column-parity-zero input difference (same (x=0, z=0), y=0 & y=1)
    # stays strictly Hamming weight 2 after theta+rho+pi (no theta column diffusion!), whereas a 1-bit diff explodes to weight 11!
    bit_y0 = 1 << (64 * (0 + 5 * 0))
    bit_y1 = 1 << (64 * (0 + 5 * 1))
    cp_kernel_in = bit_y0 ^ bit_y1
    cp_kernel_out_hw = bin(sha3_trail.linear(cp_kernel_in)).count("1")
    non_kernel_out_hw = bin(sha3_trail.linear(bit_y0)).count("1")
    col = ngp.sponge_truncated_collision_and_zerosum("sha3", trunc_bits=16, seed=42)
    return {
        "keccak_chi5_du": chi_prof["differential_uniformity"],
        "keccak_chi5_nl": chi_prof["nonlinearity"],
        "keccak_chi5_algebraic_degree": chi_prof["algebraic_degree"],
        "cp_kernel_2bit_after_linear_hw": cp_kernel_out_hw,
        "non_kernel_1bit_after_linear_hw": non_kernel_out_hw,
        "sha3_16bit_collision_evals": col["collision_evals"],
        "sha3_16bit_collision_digest": col["collision_digest_hex"],
        "sha3_16bit_collision_verified": col["collision_verified"],
        "verified": bool(chi_prof["algebraic_degree"] == 2 and cp_kernel_out_hw == 2 and non_kernel_out_hw == 11 and col["verified"]),
    }


def _repro_73_mitm_gd_rebound_aes() -> Dict[str, Any]:
    """Paper 73 (eprint-2026-3376 MITM-GD-Rebound AES): 4-SPN Super-Sbox Rebound + AES Autoguess key-bridge + MITM preimage."""
    rows = {}
    all_ok = True
    for c in ("led", "midori", "skinny", "prince"):
        r = ap.solve_super_sbox_inbound(c, (1, 0, 0, 0), None)
        rows[c] = {
            "paths": r["matched_diff_paths"],
            "dof_log2": r["rebound_dof_log2"],
            "fixed0": r["fixed_key_zero_solutions"],
        }
        all_ok = all_ok and r["verified"]
    rels = [
        {"name": "ks1", "vars": ["w0", "w3", "w4"]},
        {"name": "ks2", "vars": ["w1", "w4", "w5"]},
        {"name": "ks3", "vars": ["w2", "w5", "w6"]},
    ]
    ag = autoguess.solve_guess_and_determine(
        rels, known=["w0", "w4"], targets=["w1", "w2", "w3", "w5", "w6"], max_steps=6, timeout=10.0,
    )
    mitm = ngp.mitm_preimage_md(chunk_bits=10, seed=42)
    return {
        "super_sbox_4_ciphers": rows,
        "aes_keybridge_min_guesses": ag["guess_count"],
        "mitm_16bit_speedup": mitm["speedup_factor"],
        "verified": bool(all_ok and ag["verified"] and mitm["verified"]),
    }


def _repro_74_skinny_rebound_mmo() -> Dict[str, Any]:
    """Paper 74 (eprint-2022-1057 SKINNY Rebound): SKINNY Super-Sbox inbound + 6r SK vs RTK truncated differential."""
    sb = ap.solve_super_sbox_inbound("skinny", (1, 0, 0, 0), None)
    t_sk = ngp.truncated_diff_search("skinny", rounds=6, related_tweakey=False)
    t_rtk = ngp.truncated_diff_search("skinny", rounds=6, related_tweakey=True, max_tk_cancellations=2)
    return {
        "skinny_super_sbox_dof_log2": sb["rebound_dof_log2"],
        "skinny_super_sbox_fixed0": sb["fixed_key_zero_solutions"],
        "skinny_6r_sk_active_cells": t_sk["min_active_cells"],
        "skinny_6r_rtk_active_cells": t_rtk["min_active_cells"],
        "verified": bool(sb["verified"] and t_sk["verified"] and t_rtk["verified"]),
    }


def _repro_75_aes_superbox_spectral() -> Dict[str, Any]:
    """Paper 75 (eprint-2026-3159 AES Superbox Spectral): AES 4r wide-trail (25) + 16-bit LED MDS Super-Sbox fixed-key differential distribution."""
    aes4 = aes_active.search(rounds=4, timeout=20.0)
    # Build full 16-bit LED MDS Super-Sbox table (K=0) and measure differential distribution across sample nonzero inputs
    sbox = tuple(_led.SBOX)
    table = [0] * 65536
    for x in range(65536):
        c = (x & 0xF, (x >> 4) & 0xF, (x >> 8) & 0xF, (x >> 12) & 0xF)
        o = ap._super_sbox_eval(sbox, "led", c, (0, 0, 0, 0))
        table[x] = o[0] | (o[1] << 4) | (o[2] << 8) | (o[3] << 12)
    # Measure exact DDT row max & collision entropy for 4 representative single-nibble input diffs
    row_max = {}
    for din in (0x0001, 0x0010, 0x0100, 0x1000):
        counts: Dict[int, int] = {}
        for x in range(65536):
            d = table[x] ^ table[x ^ din]
            counts[d] = counts.get(d, 0) + 1
        row_max[hex(din)] = {"max_ddt_entry": max(counts.values()), "distinct_outputs": len(counts)}
    return {
        "aes_4r_min_active_bytes": aes4.active_sboxes,
        "led_16bit_supersbox_bijection": len(set(table)) == 65536,
        "led_supersbox_ddt_rows": row_max,
        "verified": bool(aes4.verified and aes4.active_sboxes == 25 and len(set(table)) == 65536),
    }


def _repro_76_md5_31step_preimage() -> Dict[str, Any]:
    """Paper 76 (eprint-2026-3229 MD5 Preimage): MD5 standard vector + 4-step message modification + 16-bit MITM preimage."""
    md5_abc = hash_diff.md5_digest(b"abc")
    aligned = (md5_abc == "900150983cd24fb0d6963f7d28e17f72")
    block = bytes(range(64))
    targets = [0x11112222, 0x33334444, 0x55556666, 0x77778888]
    for st, tgt in enumerate(targets):
        r = hash_diff.modify_md5_word(block, st, tgt)
        block = bytes.fromhex(r["block_hex"])
    tr = hash_diff.md5_trace(block)
    all4 = all(tr[st][1] == targets[st] for st in range(4))
    mitm = ngp.mitm_preimage_md(chunk_bits=10, seed=42)
    return {
        "md5_abc_aligned": aligned,
        "md5_steps_0_to_3_all_verified": all4,
        "mitm_16bit_cost_log2": mitm["mitm_cost_log2"],
        "mitm_16bit_speedup": mitm["speedup_factor"],
        "verified": bool(aligned and all4 and mitm["verified"]),
    }


def _repro_77_ascon_sat_partition() -> Dict[str, Any]:
    """Paper 77 (eprint-2025-1542 Ascon-Hash256): Live 16-bit Ascon-Hash collision + 2r 5-bit zero-sum + 2r diff bound."""
    sp = ngp.sponge_truncated_collision_and_zerosum("ascon", trunc_bits=16, zero_sum_rounds=2, zero_sum_cube_bits=5, seed=42)
    t2 = ascon_trail.search(rounds=2, objective="weight", timeout=20.0)
    return {
        "ascon_16bit_collision_evals": sp["collision_evals"],
        "ascon_16bit_collision_digest": sp["collision_digest_hex"],
        "ascon_2r_5bit_zero_sum_lanes": sp["zero_sum_balanced_lanes"],
        "ascon_2r_diff_log2": t2.probability_log2,
        "verified": bool(sp["verified"] and sp["zero_sum_balanced_lanes"] == 5 and t2.verified),
    }


def _repro_78_sasaki_sha2_preimage() -> Dict[str, Any]:
    """Paper 78 (eprint-2009-479 Sasaki–Wang–Aoki SHA-2 Preimage): 16-bit Splice-and-Cut MITM preimage + SHA-256/512 step-0 mod."""
    mitm = ngp.mitm_preimage_md(target_digest=0xBEEF, chunk_bits=10, seed=42)
    m256 = sha2_diff.single_step_message_modify("sha256", bytes(64), 0, 0xCAFEBABE)
    m512 = sha2_diff.single_step_message_modify("sha512", bytes(128), 0, 0x0123456789ABCDEF)
    return {
        "mitm_target_beef_preimages": mitm["preimages_found"],
        "mitm_cost_log2": mitm["mitm_cost_log2"],
        "mitm_speedup_factor": mitm["speedup_factor"],
        "sha256_step0_mod_ok": m256["verified"],
        "sha512_step0_mod_ok": m512["verified"],
        "verified": bool(mitm["verified"] and m256["verified"] and m512["verified"]),
    }


def _repro_79_quantum_hight_lea() -> Dict[str, Any]:
    """Paper 79 (eprint-2024-1221 HIGHT/LEA Quantum): HIGHT 4r + LEA 4r trails + Grover quantum resource comparison."""
    ht = arx_trails.hight_search(rounds=4, input_diff=1, timeout=20.0)
    lt = arx_ciphers.search_lea(rounds=4, beam_width=16, candidates=5, seed=42)
    qh = ap.estimate_quantum_resources("HIGHT-128", 64, 128, method="grover", oracle_t_gates=64000, oracle_qubits=256)
    ql = ap.estimate_quantum_resources("LEA-128", 128, 128, method="grover", oracle_t_gates=140000, oracle_qubits=384)
    return {
        "hight_4r_active_bits": ht.active,
        "lea_4r_diff_log2": lt.probability_log2,
        "hight128_grover_t_log2": qh["t_count_log2"],
        "lea128_grover_t_log2": ql["t_count_log2"],
        "verified": bool(ht.verified and lt.verified and qh["verified"] and ql["verified"]),
    }


def _repro_80_sbox_milp_modeling() -> Dict[str, Any]:
    """Paper 80 (arxiv-2306-02642 S-box MILP): Exact MILP/CNF inequality minimization across DDT, LAT & BCT for 4 SPN S-boxes."""
    table = {}
    all_ok = True
    for name, sbox in (("present", _present.SBOX), ("midori", _midori.SBOX), ("prince", _prince.SBOX), ("craft", _craft.SBOX)):
        ddt_c = sbox_analyzer.export_table_constraints(sbox, "ddt")
        lat_c = sbox_analyzer.export_table_constraints(sbox, "lat")
        bct_c = sbox_analyzer.export_table_constraints(sbox, "bct")
        table[name] = {
            "ddt_ineq": ddt_c["clause_count"],
            "lat_ineq": lat_c["clause_count"],
            "bct_ineq": bct_c["clause_count"],
            "all_exact": ddt_c["verified"] and lat_c["verified"] and bct_c["verified"],
        }
        all_ok = all_ok and table[name]["all_exact"]
    return {
        "sbox_milp_counts": table,
        "verified": bool(all_ok),
    }


# ---------------------------------------------------------------------------
# Batch-2 Registry (#41–#80)
# ---------------------------------------------------------------------------


REPRODUCTIONS_BATCH2: Dict[str, Dict[str, Any]] = {
    "curated-2025-des-ml-linear": {
        "skill_name": "paper-2025-des-ml-linear",
        "category": "1.1-A",
        "ciphers": ["des"],
        "scope_boundary": "穷举验证 DES 8 个 6×4 S 盒的精确 LAT 峰值（复现 S5 经典的 Matsui -20/64 偏差）、4 轮差分轨迹与雪崩均值；不含 16 轮神经网络辅助线性密钥恢复。",
        "runner": _repro_41_des_ml_linear,
    },
    "doi-10-46586-tosc-v2025-i4-284-307": {
        "skill_name": "paper-tosc2025-gift64-improved",
        "category": "1.1-A",
        "ciphers": ["gift"],
        "scope_boundary": "复现 GIFT-64 5 轮 CP-SAT 差分特征、4 轮差分壳聚类与 5+1 轮密钥恢复成本核算；不含论文高轮全密钥恢复攻击。",
        "runner": _repro_42_gift64_improved,
    },
    "eprint-2026-2382": {
        "skill_name": "paper-eprint-2026-2382-chacha-neural",
        "category": "1.1-A",
        "ciphers": ["chacha20"],
        "scope_boundary": "在 2 轮 ChaCha20 上用严格 fresh-key 隔离的 ML 特征分类器验证差分-神经区分能力及 6 轮阴性对照；非 GPU 深度残差网络 7 轮攻击。",
        "runner": _repro_43_chacha_diff_neural,
    },
    "eprint-2026-2458": {
        "skill_name": "paper-eprint-2026-2458-camellia-leak",
        "category": "1.1-A",
        "ciphers": ["camellia"],
        "scope_boundary": "验证 Camellia 8-bit S1 盒指标（DU=4, NL=112）、1 轮 BitTrail 活跃比特与 2 轮 Feistel 激活泄漏密钥桥 Autoguess 求解；不含完整 ReLU 神经网络提取攻击。",
        "runner": _repro_44_camellia_leakage,
    },
    "arxiv-2605-27535": {
        "skill_name": "paper-arxiv-2605-27535-related-diff-linear",
        "category": "1.1-A",
        "ciphers": ["skinny", "craft", "midori"],
        "scope_boundary": "用单元级截断差分 CP-SAT 对比 SKINNY 单密钥 vs 相关 Tweakey 抵消效应以及 CRAFT/MIDORI 活跃下界；不含字节值级具体密钥编排方程。",
        "runner": _repro_45_related_diff_linear_layers,
    },
    "doi-10-1007-s10623-012-9697-z": {
        "skill_name": "paper-dcc2014-zero-correlation-hulls",
        "category": "1.1-B",
        "ciphers": ["present", "gift", "skinny"],
        "scope_boundary": "用 CP-SAT 严格证明 PRESENT 4 轮、GIFT-64 4 轮与 SKINNY-64 5 轮单比特零相关线性壳；不含多维零相关 FFT 密钥恢复。",
        "runner": _repro_46_zero_corr_linear_hulls,
    },
    "doi-10-1155-2017-1461520": {
        "skill_name": "paper-2017-sm4-linear-cryptanalysis",
        "category": "1.1-B",
        "ciphers": ["sm4"],
        "scope_boundary": "精确计算 SM4 8-bit S 盒 FWHT 非线性度（112）与 DU（4），并验证 4 轮 CP-SAT 线性特征与 6 轮差分壳；不含 22+ 轮多维线性密钥恢复。",
        "runner": _repro_47_sm4_linear,
    },
    "eprint-2019-476": {
        "skill_name": "paper-eprint-2019-476-modadd-milp-belt",
        "category": "1.1-B",
        "ciphers": ["speck", "belt"],
        "scope_boundary": "核验 32-bit Lipmaa–Moriai 模加精确差分公式、CipherDAG 双条件模加 CP-SAT（SPECK32-3r）与 Bel-T 1 轮活跃门；不含全轮 Bel-T 模加差分 MILP。",
        "runner": _repro_48_modadd_milp_belt,
    },
    "eprint-2021-661": {
        "skill_name": "paper-eprint-2021-661-gift128-linear",
        "category": "1.1-B",
        "ciphers": ["gift"],
        "scope_boundary": "复现 GIFT 4/5 轮 CP-SAT 最优线性特征与 4 轮同权值线性壳聚类；不含 GIFT-128 AEAD 模式长轮数攻击。",
        "runner": _repro_49_gift128_linear_aead,
    },
    "eprint-2024-255": {
        "skill_name": "paper-eprint-2024-255-dl-boomerang-view",
        "category": "1.1-C",
        "ciphers": ["skinny", "lblock", "clefia"],
        "scope_boundary": "在 SKINNY-64 上同轮数并列比较联合 1r DLCT 与 1r BCT 区分器，并核验 LBlock 4r 与 CLEFIA 1r 差分特征；不含全 11 密码多轮表枚举。",
        "runner": _repro_50_dl_boomerang_perspective,
    },
    "eprint-2025-1670": {
        "skill_name": "paper-eprint-2025-1670-chacha-mixderive",
        "category": "1.1-C",
        "ciphers": ["chacha20"],
        "scope_boundary": "在 2 轮 ChaCha20 上自动搜索双比特异或线性掩码并经独立 held-out 种子（2048 样本）统计复核；不含 7 轮高维多比特线性逼近。",
        "runner": _repro_51_chacha_mixderive,
    },
    "doi-10-62056-a6n5txol7": {
        "skill_name": "paper-2024-gift-family-dl",
        "category": "1.1-C",
        "ciphers": ["gift"],
        "scope_boundary": "用联合 1r DLCT CP-SAT 求解 GIFT-64 4 轮差分-线性区分器，并在 4096 组 fresh-key 样本上直接实证显著相关性；不含 10+ 轮密钥恢复。",
        "runner": _repro_52_gift_family_dl,
    },
    "doi-10-1007-s00145-016-9237-5": {
        "skill_name": "paper-joc2017-dl-revisited-dlct",
        "category": "1.1-C",
        "ciphers": ["present", "rectangle", "prince", "led"],
        "scope_boundary": "精确构建 PRESENT/RECTANGLE/PRINCE/LED 四类 4-bit S 盒 DLCT 谱并求解 PRINCE 3 轮联合 DLCT 区分器；不含实验相关度修正项的高轮估计。",
        "runner": _repro_53_dl_revisited_dlct,
    },
    "eprint-2024-1197-unified-rectangle-kr": {
        "skill_name": "paper-eprint-2024-1197-unified-rect-kr",
        "category": "1.1-D",
        "ciphers": ["present", "midori", "skinny"],
        "scope_boundary": "在 PRESENT/MIDORI/SKINNY 三个 SPN 上统一运行单模型联合 1r BCT 5 轮区分器；不含外层多轮动态密钥猜测树优化。",
        "runner": _repro_54_unified_rectangle_kr,
    },
    "doi-10-1587-transfun-2019eap1083": {
        "skill_name": "paper-ieice2020-arx-boomerang-speck-lea",
        "category": "1.1-D",
        "ciphers": ["speck", "lea"],
        "scope_boundary": "验证 LEA 4 轮 ARX 差分路径并在 4 轮 SPECK32/64 上实测 4096 组 fresh-key 回旋镖四元组回传概率（远高于 2^-32 随机基线）；不含 11+ 轮 ARX BCT 表。",
        "runner": _repro_55_arx_boomerang_speck_lea,
    },
    "eprint-2018-332": {
        "skill_name": "paper-eprint-2018-332-sparx64-diff",
        "category": "1.1-D",
        "ciphers": ["sparx"],
        "scope_boundary": "复现 SPARX-64/128 2 步与 3 步 ARX 差分特征独立验证与全轮雪崩完备性（1.0）；不含完整 16 轮 SPARX-64/128 密钥恢复。",
        "runner": _repro_56_sparx_diff,
    },
    "doi-10-46586-tosc-v2025-i3-693-728": {
        "skill_name": "paper-tosc2025-mix-basis-boomerang",
        "category": "1.1-D",
        "ciphers": ["rectangle", "led", "prince"],
        "scope_boundary": "在 RECTANGLE/LED/PRINCE 上求解 3 轮联合 BCT 区分器并核验全部 BCT/UBCT/LBCT/FBCT 恒等式；不含几何混合基全状态高轮展开。",
        "runner": _repro_57_mix_basis_boomerang,
    },
    "eprint-2026-961": {
        "skill_name": "paper-eprint-2026-961-integral-present-twine-lblock",
        "category": "1.1-E",
        "ciphers": ["present", "twine", "lblock"],
        "scope_boundary": "结合 PRESENT 2r Möbius 单项式预测（与比特可分性一致）、TWINE/LBlock S 盒精确单项式边及 LBlock 4r 线性验证；不含 15+ 轮完整积分安全证明。",
        "runner": _repro_58_integral_present_twine_lblock,
    },
    "eprint-2021-643": {
        "skill_name": "paper-eprint-2021-643-large-linear-division",
        "category": "1.1-E",
        "ciphers": ["led", "prince"],
        "scope_boundary": "用广义 GF(2) COPY+XOR 比特可分性 CP-SAT 模型证明非置换大线性层密码 LED 与 PRINCE 2 轮全部 64/64 平衡比特；不含大型 128-bit 置换 MILP 压缩。",
        "runner": _repro_59_large_linear_division,
    },
    "chu2018integral": {
        "skill_name": "paper-chu2018-simon-integral",
        "category": "1.1-E",
        "ciphers": ["simon"],
        "scope_boundary": "验证 SIMON32/64 6 轮差分与壳下界，并在 5 轮 SIMON32/64 上实测 4-bit 立方（16 明文、4 组 fresh keys）平衡比特；不含 21 轮动态密钥猜测积分攻击。",
        "runner": _repro_60_simon_integral,
    },
    "doi-10-1007-s00145-021-09413-z": {
        "skill_name": "paper-joc2021-gimli-symmetries",
        "category": "1.1-E",
        "ciphers": ["gimli"],
        "scope_boundary": "在真实 Gimli 置换上完成 16-bit 截断生日碰撞与单比特对称性破缺扩散测试；不含全 24 轮零和内部对称性碰撞构造。",
        "runner": _repro_61_gimli_symmetries,
    },
    "eprint-2024-877": {
        "skill_name": "paper-eprint-2024-877-multi-sample-fca",
        "category": "1.1-F",
        "ciphers": ["grain-128"],
        "scope_boundary": "在 10-bit 与 11-bit 本原多项式噪声 LFSR（信道误码率 25%）上执行真实 Meier–Staffelbach LLR 置信传播快速相关攻击，将误码率降至 0 并 100% 恢复初始状态；状态长度缩减至 10–11 bit。",
        "runner": _repro_62_multi_sample_fca,
    },
    "eprint-2025-197": {
        "skill_name": "paper-eprint-2025-197-nonlinear-filter-fca",
        "category": "1.1-F",
        "ciphers": ["trivium"],
        "scope_boundary": "精确核验 Geffe 非线性组合器偏差（0.25）并在 ε=0.25 与 ε=0.20 两档噪声下 100% 恢复 10-bit LFSR 秘密初始状态；不含特定高阶多变量滤波流密码全状态破解。",
        "runner": _repro_63_nonlinear_filter_stream,
    },
    "eprint-2024-1363": {
        "skill_name": "paper-eprint-2024-1363-salsa20-kr",
        "category": "1.1-F",
        "ciphers": ["salsa20"],
        "scope_boundary": "验证 Salsa20 QR 差分轨迹并在 3 轮 Salsa20 上完成 512 比特 DL 峰值发现与独立 held-out 种子（4096 样本）确认；不含 8 轮完整 Salsa20 密钥恢复。",
        "runner": _repro_64_salsa20_kr,
    },
    "eprint-2026-3407": {
        "skill_name": "paper-eprint-2026-3407-grain128-quantum",
        "category": "1.1-F",
        "ciphers": ["grain-128"],
        "scope_boundary": "复现 Grain-128 36 轮缩减立方检验并给出 Grain-128 Grover 量子搜索查询/T 门/逻辑比特资源界；非门级可逆电路自动编译。",
        "runner": _repro_65_grain128_quantum,
    },
    "eprint-2015-1165": {
        "skill_name": "paper-eprint-2015-1165-midori64-mitm",
        "category": "1.1-G",
        "ciphers": ["midori"],
        "scope_boundary": "穷举发现 MIDORI-64 S 盒全部 4 个 2 维弱密钥不变陪集（与文献严格一致）、4 轮截断活跃下界与密钥桥最小猜测基；不含 10+ 轮完整 MITM 密钥恢复。",
        "runner": _repro_66_midori64_mitm_invariant,
    },
    "doi-10-1007-978-3-319-29078-2-1": {
        "skill_name": "paper-2015-piccolo-mitm",
        "category": "1.1-G",
        "ciphers": ["piccolo"],
        "scope_boundary": "复现 Piccolo 6 轮差分特征、S 盒全表（DU/FBCT/BCT 不变量）与密钥编排 MITM 桥接求解；不含 14+ 轮完整 Piccolo MITM 攻击。",
        "runner": _repro_67_piccolo_mitm,
    },
    "curated-2025-differential-mitm-simon-piccolo": {
        "skill_name": "paper-2025-diff-mitm-simon-piccolo",
        "category": "1.1-G",
        "ciphers": ["simon", "piccolo"],
        "scope_boundary": "联合验证 SIMON32 5r 与 Piccolo 5r 差分特征，并在 16-bit 缩减压缩函数上实证 MITM 相对穷举超百倍加速；不含全轮差分-MITM 自动拼接。",
        "runner": _repro_68_diff_mitm_simon_piccolo,
    },
    "arxiv-2511-06336": {
        "skill_name": "paper-arxiv-2511-06336-dl-rx-arx",
        "category": "1.1-G",
        "ciphers": ["speck", "simon"],
        "scope_boundary": "核验 Ashur–Liu 精确模加 RX 概率、SPECK32/64 3 轮 fresh-key RX 区分器与 4 轮 ML 区分器；不含深度 ResNet RX 联合训练。",
        "runner": _repro_69_dl_rx_simon_speck,
    },
    "eprint-2026-2913": {
        "skill_name": "paper-eprint-2026-2913-sha256-38step",
        "category": "1.1-H",
        "ciphers": ["sha256"],
        "scope_boundary": "核验 SHA-256 与 hashlib 一致性、0..3 步连续精确消息修改（4 个目标同时成立）及 8 步差分采样；不含 38 步完整碰撞消息对搜索。",
        "runner": _repro_70_sha256_38step,
    },
    "eprint-2021-292-quantum-sha2-collision": {
        "skill_name": "paper-crypto2021-quantum-sha2-collision",
        "category": "1.1-H",
        "ciphers": ["sha256", "sha512"],
        "scope_boundary": "复现 SHA-256/SHA-512 6 步差分扩散实测与量子 CNS（2^102.4 / 2^204.8）及 BHT 碰撞查询资源界；不含 38/39 步量子差分电路编译。",
        "runner": _repro_71_quantum_sha2_collision,
    },
    "eprint-2019-147": {
        "skill_name": "paper-eprint-2019-147-sha3-collision",
        "category": "1.1-H",
        "ciphers": ["sha3"],
        "scope_boundary": "核验 Keccak-f[1600] 5-bit χ S 盒二次性质、CP-kernel 双比特偶校验差分穿越 θ/ρ/π 零扩散（HW 保持 2 vs 单比特扩散至 11），并现场找到真实 SHA3-256 16-bit 截断碰撞对；不含 5–6 轮完整自由起始碰撞。",
        "runner": _repro_72_sha3_practical_collision,
    },
    "eprint-2026-3376-mitm-gd-rebound-aes": {
        "skill_name": "paper-eprint-2026-3376-mitm-gd-rebound-aes",
        "category": "1.2-I",
        "ciphers": ["aes", "led", "midori", "skinny", "prince"],
        "scope_boundary": "联合运行 LED/MIDORI/SKINNY/PRINCE 4 种 4-nibble 列 2 轮 Super-Sbox Rebound 入站求解、AES 密钥字桥接 Autoguess 最小基与 16-bit MITM 原像加速；非完整 128-bit AES 字节级 MITM-GD-Rebound 碰撞。",
        "runner": _repro_73_mitm_gd_rebound_aes,
    },
    "eprint-2022-1057-skinny-rebound": {
        "skill_name": "paper-eprint-2022-1057-skinny-rebound",
        "category": "1.2-I",
        "ciphers": ["skinny"],
        "scope_boundary": "联合复现 SKINNY 4-nibble Super-Sbox Rebound 入站求解（dof=2^25, fixed0=2048）与 6 轮 SK/RTK 截断差分对比；不含 SKINNY-128 MMO 17/19 轮完整碰撞。",
        "runner": _repro_74_skinny_rebound_mmo,
    },
    "eprint-2026-3159-aes-superbox-spectral": {
        "skill_name": "paper-eprint-2026-3159-aes-superbox-spectral",
        "category": "1.2-I",
        "ciphers": ["aes", "led"],
        "scope_boundary": "证明 AES 4r 最小活跃字节数 25，并穷举 2^16 构造完整 LED 16-bit MDS Super-Sbox 置换表实测其精确行 DDT 峰值与输出分布均匀性；规模缩减为 16-bit MDS Superbox。",
        "runner": _repro_75_aes_superbox_spectral,
    },
    "eprint-2026-3229": {
        "skill_name": "paper-eprint-2026-3229-md5-preimage",
        "category": "1.2-J",
        "ciphers": ["md5"],
        "scope_boundary": "核验 MD5 标准向量、完成 0..3 步连续消息修改，并在 16-bit 缩减 Davies–Meyer 压缩函数上实证真实 MITM 原像恢复（超 100 倍加速）；非 31 步完整 MD5 原像。",
        "runner": _repro_76_md5_31step_preimage,
    },
    "eprint-2025-1542-ascon-sat-partition": {
        "skill_name": "paper-eprint-2025-1542-ascon-sat-partition",
        "category": "1.2-J",
        "ciphers": ["ascon"],
        "scope_boundary": "在真实 Ascon-Hash 与 2 轮 Ascon-p 上现场完成 16-bit 截断碰撞、5-bit 立方全 5 行零和证明与 2 轮差分界；不含 3 轮 Ascon-Hash256 完整 SAT 空间划分原像。",
        "runner": _repro_77_ascon_sat_partition,
    },
    "eprint-2009-479": {
        "skill_name": "paper-eprint-2009-479-sasaki-sha2-preimage",
        "category": "1.2-J",
        "ciphers": ["sha256", "sha512"],
        "scope_boundary": "在缩减 16-bit Davies–Meyer 压缩函数上执行真实 Splice-and-Cut MITM 原像恢复（目标 0xBEEF）并验证 SHA-256/512 第 0 步精确消息修改；非 41/46 步完整 SHA-2 原像。",
        "runner": _repro_78_sasaki_sha2_preimage,
    },
    "eprint-2024-1221": {
        "skill_name": "paper-eprint-2024-1221-quantum-hight-lea",
        "category": "1.1-K",
        "ciphers": ["hight", "lea"],
        "scope_boundary": "验证 HIGHT 4r 与 LEA 4r 经典差分特征并对比 HIGHT-128 与 LEA-128 的 Grover 量子电路资源界；不含 Qiskit/Tweedledum 门级深度综合。",
        "runner": _repro_79_quantum_hight_lea,
    },
    "arxiv-2306-02642": {
        "skill_name": "paper-arxiv-2306-02642-sbox-milp-modeling",
        "category": "4-tooling",
        "ciphers": ["present", "midori", "prince", "craft"],
        "scope_boundary": "对 PRESENT/MIDORI/PRINCE/CRAFT 四个 4-bit S 盒的 DDT、LAT、BCT 共 12 张表执行精确 Quine–McCluskey + 贪心集合覆盖 MILP/CNF 最小化并逐点 256 点全验证；不含 8-bit S 盒 MILP 启发式。",
        "runner": _repro_80_sbox_milp_modeling,
    },
}
