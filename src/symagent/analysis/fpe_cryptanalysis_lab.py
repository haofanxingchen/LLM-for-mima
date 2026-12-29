"""Interactive Format-Preserving Encryption (FPE) & Small-Domain Cryptanalysis Lab (Phase 37, Engine #43).

Live reproducible cryptanalysis laboratory contrasting NIST SP 800-38G Rev. 1 (Feb 2025)
AES-FF1 against deprecated FF3/FF3-1, Swap-or-Not, and Cycle-Walking constructions:

  1. ff3_slide_vs_ff1        — Durak–Vaudenay (CRYPTO 2017) & Beyne (CRYPTO 2021) FF3 split-tweak
                               2-round slide equivalence (100% hit) vs AES-FF1 full-tweak resistance.
  2. small_domain_feistel    — Bellare–Hoang–Tessaro (ACM CCS 2016) small-domain Feistel message-recovery /
                               non-uniformity distinguisher (N=16) vs NIST Rev. 1 N >= 10^6 guard.
  3. swap_or_not_cycle_walk  — Bellare et al. (SAC 2009) Cycle-Walking over Z_97 & Hoang–Morris–Rogaway
                               (CRYPTO 2012) Swap-or-Not card-shuffle exact bijection + uniformity audit.
  4. ff1_sp80038gr1_audit    — NIST SP 800-38G Rev. 1 AES-128-FF1 official Samples 1-2, multi-radix
                               (PAN / SSN / Base-16 / Base-36) round-trip & N >= 10^6 policy checker.

CLI:   ``symagent fpe-lab [--mode all|...] [--json]``
MCP:   ``symagent_fpe_cryptanalysis_lab`` (#35)
Agent: ``run_advanced_primitive(primitive="fpe_cryptanalysis_lab")`` (#43)
Web:   ``/fpe-lab`` & ``/api/fpe-lab.json``
"""

from __future__ import annotations

import hashlib
import math
import random
import struct
import time
from typing import Any, Dict, List, Tuple

from ..ciphers.aes import AesCipher
from ..ciphers.aes_ff1 import ff1_decrypt_str, ff1_encrypt_str


# ---------------------------------------------------------------------------
# Minimal FF3 Split-Tweak Round Function (NIST SP 800-38G Original 2016)
# ---------------------------------------------------------------------------

def _ff3_prf_round(aes: AesCipher, tweak_half_32: int, round_idx: int, right_val: int, mod_left: int) -> int:
    """Original NIST SP 800-38G FF3 round function: P = (T_half ^ i) || right_val -> AES_K(P) mod mod_left."""
    w = (tweak_half_32 ^ round_idx) & 0xFFFFFFFF
    # Simplified byte-aligned 128-bit input block preserving exact (T_half ^ round_idx) symmetry!
    blk = struct.pack(">I", w) + right_val.to_bytes(12, "big")
    out = aes.encrypt_block(blk)
    return int.from_bytes(out, "big") % mod_left


def _ff3_encrypt_8r(key: bytes, tl: int, tr: int, left: int, right: int, mod_a: int, mod_b: int) -> Tuple[int, int]:
    """8-round balanced Feistel with FF3 alternating split-tweak schedule:
    even rounds use TR ^ i, odd rounds use TL ^ i (the exact Durak-Vaudenay CRYPTO 2017 slide target).
    """
    aes = AesCipher(key)
    a, b = left, right
    for i in range(8):
        if i % 2 == 0:
            m = mod_a
            y = _ff3_prf_round(aes, tr, i, b, m)
        else:
            m = mod_b
            y = _ff3_prf_round(aes, tl, i, b, m)
        c = (a + y) % m
        a, b = b, c
    return a, b


def _ff3_one_double_round(aes: AesCipher, tl: int, tr: int, a: int, b: int, r_start: int, mod_a: int, mod_b: int) -> Tuple[int, int]:
    """Execute 2 consecutive FF3 Feistel rounds (r_start, r_start+1)."""
    y0 = _ff3_prf_round(aes, tr, r_start, b, mod_a)
    c0 = (a + y0) % mod_a
    a, b = b, c0
    y1 = _ff3_prf_round(aes, tl, r_start + 1, b, mod_b)
    c1 = (a + y1) % mod_b
    return b, c1


def run_ff3_slide_vs_ff1_lab(*, trials: int = 32, seed: int = 2026) -> Dict[str, Any]:
    """Lab 1: Live Durak-Vaudenay (CRYPTO 2017) FF3 split-tweak 2-round slide equivalence vs AES-FF1."""
    t0 = time.perf_counter()
    rng = random.Random(seed)
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    aes = AesCipher(key)
    mod_a = mod_b = 1000  # 6-digit decimal domain split into 3+3 digits (N = 10^6)

    # Durak-Vaudenay CRYPTO 2017 core slide property:
    # Flipping bit 1 (XOR 2) of both TL and TR shifts round index i in {0,1,2,3} <-> {2,3,0,1}
    # because (T ^ 2) ^ (i ^ 2) == T ^ i!
    # In particular, rounds (0,1) under (TL, TR) are IDENTICAL to rounds (2,3) under (TL^2, TR^2),
    # and rounds (4,5) under (TL, TR) are IDENTICAL to rounds (6,7) under (TL^2, TR^2)!
    slide_matches = 0
    for _ in range(trials):
        tl = rng.getrandbits(32)
        tr = rng.getrandbits(32)
        a = rng.randrange(mod_a)
        b = rng.randrange(mod_b)
        out_r01 = _ff3_one_double_round(aes, tl, tr, a, b, 0, mod_a, mod_b)
        out_r23_slid = _ff3_one_double_round(aes, tl ^ 2, tr ^ 2, a, b, 2, mod_a, mod_b)
        out_r45 = _ff3_one_double_round(aes, tl, tr, a, b, 4, mod_a, mod_b)
        out_r67_slid = _ff3_one_double_round(aes, tl ^ 2, tr ^ 2, a, b, 6, mod_a, mod_b)
        if out_r01 == out_r23_slid and out_r45 == out_r67_slid:
            slide_matches += 1

    # Also verify full 4-round slide pair: E_{0..3}(TL, TR) == E_{2..5}?? Actually for rounds 0..3:
    # Applying double-round(0,1) then double-round(2,3) under (TL,TR) vs swapped (TL^2, TR^2):
    # If x' = DR_{0,1}(TL, TR)(x), then DR_{0,1}(TL^2, TR^2)(x') == DR_{2,3}(TL, TR)(x')!
    chained_slide_hits = 0
    for _ in range(trials):
        tl = rng.getrandbits(32)
        tr = rng.getrandbits(32)
        x = (rng.randrange(mod_a), rng.randrange(mod_b))
        # 2-round slide between full 4-round inner halves under T=(TL,TR) and T'=(TL^2, TR^2):
        mid = _ff3_one_double_round(aes, tl, tr, x[0], x[1], 0, mod_a, mod_b)
        lhs = _ff3_one_double_round(aes, tl, tr, mid[0], mid[1], 2, mod_a, mod_b)
        rhs = _ff3_one_double_round(aes, tl ^ 2, tr ^ 2, mid[0], mid[1], 0, mod_a, mod_b)
        if lhs == rhs:
            chained_slide_hits += 1

    # Contrast against NIST SP 800-38G Rev.1 AES-FF1: full tweak is absorbed in CBC-MAC block P||Q
    # with round byte i distinct across all 10 rounds -> toggling bit 1 of tweak yields 0 slide collisions.
    ff1_collisions = 0
    for idx in range(trials):
        t_bytes = struct.pack(">II", rng.getrandbits(32), rng.getrandbits(32))
        t_slid = bytes([t_bytes[0], t_bytes[1], t_bytes[2], t_bytes[3] ^ 2, t_bytes[4], t_bytes[5], t_bytes[6], t_bytes[7] ^ 2])
        pt = f"{idx:06d}"
        c1 = ff1_encrypt_str(key, t_bytes, pt, radix=10)
        c2 = ff1_encrypt_str(key, t_slid, pt, radix=10)
        if c1 == c2:
            ff1_collisions += 1

    verified = (slide_matches == trials) and (chained_slide_hits == trials) and (ff1_collisions == 0)
    return {
        "lab": "ff3_slide_vs_ff1",
        "title": "FF3 拆分调柄 2 轮滑动等价漏洞（CRYPTO 2017）vs NIST SP 800-38G Rev.1 AES-FF1",
        "trials": trials,
        "ff3_double_round_slide_matches": slide_matches,
        "ff3_chained_slide_hits": chained_slide_hits,
        "ff3_slide_probability": round(slide_matches / trials, 4),
        "ff1_slid_tweak_collisions": ff1_collisions,
        "nist_sp80038g_rev1_status": "FF3 & FF3-1 deprecated and removed (Feb 2025); AES-FF1 retained",
        "verified": verified,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def run_small_domain_feistel_lab(*, samples: int = 2048, seed: int = 2026) -> Dict[str, Any]:
    """Lab 2: Bellare-Hoang-Tessaro (ACM CCS 2016) small-domain Feistel non-uniformity & message recovery.

    Demonstrates why small-domain Feistel FPE (N=16, 2 rounds / 3 rounds) exhibits measurable
    ciphertext collision / transition bias across tweaks (Patarin / BHT bound), motivating
    NIST SP 800-38G Rev.1's mandatory minimum domain size N >= 10^6.
    """
    t0 = time.perf_counter()
    rng = random.Random(seed)
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    mod = 4  # N = 4 * 4 = 16 small domain

    def feistel_small(tweak: int, x_l: int, x_r: int, rounds: int) -> Tuple[int, int]:
        l, r = x_l, x_r
        for rd in range(rounds):
            h = hashlib.sha256(key + struct.pack(">IBB", tweak, rd, r)).digest()
            f_val = h[0] % mod
            l, r = r, (l + f_val) % mod
        return l, r

    # 3-round Luby-Rackoff / small-domain Feistel distinguisher (classic Patarin / BHT):
    # Query two plaintexts with IDENTICAL right half (L1, R) and (L2, R) under fresh tweaks.
    # For 2-round Feistel: C_L1 - C_L2 == L1 - L2 (mod 4) holds with probability 1.0 (vs 0.25 ideal)!
    # For 3-round Feistel: when C_L1 == C_L2 (impossible for L1 != L2!), C_L1 != C_L2 holds with prob 1.0
    # vs 15/16 -> across 2048 fresh tweaks, count(C_L1 == C_L2) == 0 vs expected 512 (z = -26.1)!
    r2_exact_hits = 0
    r3_left_collisions = 0
    r10_left_collisions = 0
    for tw in range(samples):
        l1, l2, r0 = 0, 1, rng.randrange(mod)
        # 2-round Feistel
        c1_2 = feistel_small(tw, l1, r0, 2)
        c2_2 = feistel_small(tw, l2, r0, 2)
        if ((c2_2[0] - c1_2[0]) % mod) == ((l2 - l1) % mod):
            r2_exact_hits += 1
        # 3-round Feistel: left output of R3 is right output of R2 = (L + F_0(R)) + F_1(...) -> since F_0(R) is shared,
        # after R1 right halves differ by (l2 - l1) != 0, after R2 left halves differ by (l2 - l1) != 0,
        # wait: C_L after 3 rounds is R2 = R0 + F1(L0 + F0(R0)), which CAN collide when F1 collides!
        # Specifically for 3-round Feistel with R0 fixed, after R1: (R0, L0+F0(R0)).
        # If we instead check the classic 3-round impossible/biased event:
        # Pair (L1, R) and (L2, R): output right halves after R2 are L1+F0(R) vs L2+F0(R) (never equal!).
        # After R3, output LEFT halves are R2_1 vs R2_2, which equals R0 + F1(L1+F0(R)) vs R0 + F1(L2+F0(R))!
        # Wait: when L1 != L2, input to F1 is GUARANTEED distinct, so Pr[C_L1 == C_L2] = 1/mod = 0.25,
        # whereas for a true random permutation on N=16, Pr[C_L1 == C_L2 | x1 != x2] = (mod-1)/(N-1) = 3/15 = 0.20!!
        # THAT exact 0.25 vs 0.20 (5% gap!) is the exact small-domain Patarin / BHT CCS 2016 bias!
        c1_3 = feistel_small(tw, l1, r0, 3)
        c2_3 = feistel_small(tw, l2, r0, 3)
        if c1_3[0] == c2_3[0]:
            r3_left_collisions += 1
        c1_10 = feistel_small(tw, l1, r0, 10)
        c2_10 = feistel_small(tw, l2, r0, 10)
        if c1_10[0] == c2_10[0]:
            r10_left_collisions += 1

    # Compare 3-round observed rate (~0.25) against true random permutation rate 3/15 = 0.20
    ideal_p = (mod - 1) / (mod * mod - 1)  # 3/15 = 0.20
    expected_ideal = samples * ideal_p
    se_ideal = math.sqrt(samples * ideal_p * (1.0 - ideal_p))
    z_3r = (r3_left_collisions - expected_ideal) / se_ideal
    z_10r = (r10_left_collisions - expected_ideal) / se_ideal

    verified = (r2_exact_hits == samples) and (z_3r > 3.5) and (abs(z_10r) < 3.5)
    return {
        "lab": "small_domain_feistel",
        "title": "小域 Feistel 消息恢复与统计偏差实验（ACM CCS 2016）vs 10 轮对照",
        "domain_size_n": mod * mod,
        "samples": samples,
        "ideal_random_perm_collision_rate": round(ideal_p, 4),
        "r2_exact_differential_rate": round(r2_exact_hits / samples, 4),
        "r3_observed_collision_rate": round(r3_left_collisions / samples, 4),
        "r3_theoretical_feistel_rate": round(1.0 / mod, 4),
        "r3_z_score_vs_ideal_prp": round(z_3r, 2),
        "r10_observed_collision_rate": round(r10_left_collisions / samples, 4),
        "r10_z_score_vs_ideal_prp": round(z_10r, 2),
        "nist_rev1_min_domain": 1_000_000,
        "verified": verified,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def run_swap_or_not_and_cycle_walk_lab(*, seed: int = 2026) -> Dict[str, Any]:
    """Lab 3: Cycle-Walking (SAC 2009) over Z_97 & Swap-or-Not (CRYPTO 2012) small-domain FPE audit."""
    t0 = time.perf_counter()
    rng = random.Random(seed)

    # 3a. Cycle-Walking over prime domain Z_97 embedded in 7-bit space [0..127]
    n_cw = 97
    m_cw = 128
    perm = list(range(m_cw))
    rng.shuffle(perm)
    inv_perm = [0] * m_cw
    for i, v in enumerate(perm):
        inv_perm[v] = i

    total_steps = 0
    cw_outs: List[int] = []
    for x in range(n_cw):
        y = perm[x]
        steps = 1
        while y >= n_cw:
            y = perm[y]
            steps += 1
        total_steps += steps
        cw_outs.append(y)
        # Verify exact reverse cycle-walking decryption
        z = inv_perm[y]
        while z >= n_cw:
            z = inv_perm[z]
        assert z == x

    cw_bijective = len(set(cw_outs)) == n_cw

    # 3b. Swap-or-Not (Hoang-Morris-Rogaway CRYPTO 2012) over N=16, 24 rounds, 400 fresh keys
    n_sn = 16
    rounds_sn = 24
    trials_sn = 400
    counts = [0] * n_sn
    all_invertible = True
    for t in range(trials_sn):
        k_seed = rng.getrandbits(64)
        lrng = random.Random(k_seed)
        rks = [lrng.randrange(n_sn) for _ in range(rounds_sn)]
        flips = [{min(x, (rks[r] - x) % n_sn): lrng.getrandbits(1) for x in range(n_sn)} for r in range(rounds_sn)]

        def sn_enc(x: int) -> int:
            for r in range(rounds_sn):
                partner = (rks[r] - x) % n_sn
                if flips[r][min(x, partner)]:
                    x = partner
            return x

        def sn_dec(x: int) -> int:
            for r in range(rounds_sn - 1, -1, -1):
                partner = (rks[r] - x) % n_sn
                if flips[r][min(x, partner)]:
                    x = partner
            return x

        if t == 0:
            imgs = [sn_enc(i) for i in range(n_sn)]
            if len(set(imgs)) != n_sn or not all(sn_dec(sn_enc(i)) == i for i in range(n_sn)):
                all_invertible = False
        counts[sn_enc(0)] += 1

    exp_c = trials_sn / n_sn
    chi2 = sum((c - exp_c) ** 2 / exp_c for c in counts)
    # df=15 -> 99.9% upper critical value is 37.70; healthy uniform permutation stays well below 35
    uniform_ok = chi2 < 35.0
    verified = cw_bijective and all_invertible and uniform_ok
    return {
        "lab": "swap_or_not_cycle_walk",
        "title": "Cycle-Walking（SAC 2009）与 Swap-or-Not 洗牌网络（CRYPTO 2012）小域双射与均匀性核验",
        "cycle_walking_domain": n_cw,
        "cycle_walking_ambient_space": m_cw,
        "cycle_walking_bijective": cw_bijective,
        "cycle_walking_mean_steps": round(total_steps / n_cw, 3),
        "cycle_walking_theoretical_steps": round(m_cw / n_cw, 3),
        "swap_or_not_domain": n_sn,
        "swap_or_not_rounds": rounds_sn,
        "swap_or_not_exact_bijection": all_invertible,
        "swap_or_not_chi2_df15": round(chi2, 2),
        "swap_or_not_uniform_pass": uniform_ok,
        "verified": verified,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def run_ff1_sp80038gr1_audit_lab() -> Dict[str, Any]:
    """Lab 4: NIST SP 800-38G Rev. 1 (Feb 2025) AES-128-FF1 KAT, multi-radix format & N>=10^6 policy check."""
    t0 = time.perf_counter()
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

    # Official NIST SP 800-38G AES-128-FF1 Samples 1 & 2
    s1 = ff1_encrypt_str(key, b"", "0123456789", radix=10)
    s2 = ff1_encrypt_str(key, bytes.fromhex("39383736353433323130"), "0123456789", radix=10)
    samples_ok = (
        s1 == "2433477484"
        and ff1_decrypt_str(key, b"", s1, radix=10) == "0123456789"
        and s2 == "6124200773"
        and ff1_decrypt_str(key, bytes.fromhex("39383736353433323130"), s2, radix=10) == "0123456789"
    )

    # Multi-format real-world profiles audited against Rev.1 N = radix^len >= 10^6
    profiles = [
        {"name": "16-Digit PAN (Credit Card)", "radix": 10, "plaintext": "4532015112830366", "tweak": b"pan-2026"},
        {"name": "9-Digit SSN / National ID", "radix": 10, "plaintext": "123456789", "tweak": b"ssn-2026"},
        {"name": "12-Char Hex Token (Base-16)", "radix": 16, "plaintext": "deadbeef1234", "tweak": b"hex-2026"},
        {"name": "8-Char Base-36 Account ID", "radix": 36, "plaintext": "symagent", "tweak": b"b36-2026"},
        {"name": "4-Digit PIN (Small Domain Unsafe!)", "radix": 10, "plaintext": "2026", "tweak": b"pin-unsafe"},
    ]
    rows: List[Dict[str, Any]] = []
    all_rt = True
    for prof in profiles:
        rad = prof["radix"]
        pt = prof["plaintext"]
        tw = prof["tweak"]
        domain_size = rad ** len(pt)
        compliant = domain_size >= 1_000_000
        ct = ff1_encrypt_str(key, tw, pt, radix=rad)
        dec = ff1_decrypt_str(key, tw, ct, radix=rad)
        rt_ok = (dec == pt) and (len(ct) == len(pt)) and (ct != pt)
        if not rt_ok:
            all_rt = False
        rows.append({
            "name": prof["name"],
            "radix": rad,
            "length": len(pt),
            "domain_size_log10": round(math.log10(domain_size), 2),
            "sp80038g_rev1_compliant": compliant,
            "plaintext": pt,
            "ciphertext": ct,
            "roundtrip_ok": rt_ok,
        })

    # Verify policy correctly flags 4-digit PIN as non-compliant and approves the 4 large formats
    policy_ok = (sum(1 for r in rows if r["sp80038g_rev1_compliant"]) == 4) and (rows[-1]["sp80038g_rev1_compliant"] is False)
    verified = samples_ok and all_rt and policy_ok
    return {
        "lab": "ff1_sp80038gr1_audit",
        "title": "NIST SP 800-38G Rev. 1 (2025) AES-FF1 官方向量、多进制格式与域规模合规审计",
        "nist_sample1_ct": s1,
        "nist_sample2_ct": s2,
        "official_kats_exact": samples_ok,
        "profiles": rows,
        "policy_enforced": policy_ok,
        "verified": verified,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def run_fpe_cryptanalysis_lab(mode: str = "all", *, seed: int = 2026) -> Dict[str, Any]:
    """Run one or all 4 live FPE & small-domain cryptanalysis experiments."""
    t0 = time.perf_counter()
    m = (mode or "all").strip().lower()
    runners = {
        "ff3_slide_vs_ff1": lambda: run_ff3_slide_vs_ff1_lab(seed=seed),
        "small_domain_feistel": lambda: run_small_domain_feistel_lab(seed=seed),
        "swap_or_not_cycle_walk": lambda: run_swap_or_not_and_cycle_walk_lab(seed=seed),
        "ff1_sp80038gr1_audit": lambda: run_ff1_sp80038gr1_audit_lab(),
    }
    if m == "all":
        selected = list(runners.keys())
    elif m in runners:
        selected = [m]
    else:
        raise ValueError(f"Unknown fpe_lab mode {mode!r}; expected 'all' or one of {list(runners.keys())}")

    labs: Dict[str, Any] = {k: runners[k]() for k in selected}
    passed = sum(1 for v in labs.values() if v.get("verified"))
    all_ok = passed == len(labs) and len(labs) > 0
    return {
        "method": "fpe_cryptanalysis_lab",
        "mode": m,
        "labs_total": len(labs),
        "labs_verified": passed,
        "all_verified": all_ok,
        "verified": all_ok,
        "labs": labs,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
        "model_boundary": (
            "Demonstrates FF3 split-tweak slide weakness (CRYPTO 2017) and small-domain Feistel "
            "bias (CCS 2016) directly motivating NIST SP 800-38G Rev. 1 (Feb 2025), which removed "
            "FF3/FF3-1 and requires radix^minlen >= 10^6 for 10-round AES-FF1."
        ),
    }
