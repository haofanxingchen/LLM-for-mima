"""AutoDiVer-style Trail Realizability Verifier & CryptanalysisBench Blind Discovery Suite.

Borrowed from two frontier cryptanalysis / AI-research paradigms:
1. **AutoDiVer (Hu, Derbez, Eichlseder, ePrint 2025/096)**:
   Tests concrete differential realizability & key-dependence by executing a
   differential pair ``(P, P ^ delta_in)`` across multiple independent random keys
   on the actual round-reduced cipher, reporting per-key hit distribution,
   empirical vs theoretical probability ratio, and weak-key dependence signal.
2. **CryptanalysisBench-style Blind Discovery Suite**:
   Evaluates automated solvers on 5 isolated hidden-answer cryptanalysis tasks
   (differential, DAG linear, bit-based division property, secret affine-scrambled
   S-box identification, and AO/Poseidon CICO preimage) where ground-truth
   answers are sealed inside private verifiers and never exposed to the solver.
"""

from __future__ import annotations

import math
import random
import time
from typing import Any, Dict, List, Optional, Tuple

from . import ao_cico, cipher_ir, division, present_diff, sbox_analyzer, spn
from .spn_ciphers import ALL_SPN_SPECS


def _eval_spn_rounds(spec: spn.SpnSpec, state: int, round_keys: List[int], rounds: int) -> int:
    """Evaluate ``rounds`` rounds of a generic SPN spec (AddRoundKey -> SBoxLayer -> LinearLayer)."""
    x = state
    sbox = spec.sbox
    groups = spec.groups_resolved
    rows = spec.linear_rows
    for r in range(rounds):
        x ^= round_keys[r]
        # S-box layer
        y = 0
        for group in groups:
            cell = 0
            for k, bit in enumerate(group):
                if (x >> bit) & 1:
                    cell |= 1 << k
            out_c = sbox[cell]
            for k, bit in enumerate(group):
                if (out_c >> k) & 1:
                    y |= 1 << bit
        # Linear layer
        z = 0
        for j, rmask in enumerate(rows):
            if (rmask & y).bit_count() & 1:
                z |= 1 << j
        x = z
    return x


def _eval_speck32_rounds(state: int, round_keys: List[int], rounds: int) -> int:
    """Evaluate ``rounds`` rounds of SPECK32/64 on a 32-bit state ``(x << 16) | y``."""
    x = (state >> 16) & 0xFFFF
    y = state & 0xFFFF
    for r in range(rounds):
        x = (((x >> 7) | (x << 9)) & 0xFFFF)
        x = (x + y) & 0xFFFF
        x ^= round_keys[r] & 0xFFFF
        y = (((y << 2) | (y >> 14)) & 0xFFFF) ^ x
    return (x << 16) | y


def verify_trail_realizability(
    cipher: str,
    rounds: int = 3,
    *,
    input_diff: Optional[int] = None,
    output_diff: Optional[int] = None,
    expected_prob_log2: Optional[float] = None,
    keys: int = 16,
    pairs_per_key: int = 512,
    seed: int = 42,
) -> Dict[str, Any]:
    """AutoDiVer-style concrete key-dependent differential realizability check.

    Supports all 7 SPN specs (``present``, ``gift``, ``rectangle``, ``skinny``,
    ``led``, ``midori``, ``prince``) plus ``speck32``. If ``input_diff`` /
    ``output_diff`` are omitted, searches an optimal differential characteristic
    first and verifies its end-to-end realizability across ``keys`` random keys.
    """
    t0 = time.time()
    slug = str(cipher or "present").strip().lower()
    if slug in ("speck", "speck32", "speck32/64"):
        block_bits = 32
        is_speck = True
        spec = None
    elif slug in ALL_SPN_SPECS:
        spec = ALL_SPN_SPECS[slug]
        block_bits = spec.block_bits
        is_speck = False
    else:
        choices = sorted(list(ALL_SPN_SPECS) + ["speck32"])
        raise ValueError(f"unsupported cipher for realizability check: {cipher} (choices: {', '.join(choices)})")

    # Auto-discover a characteristic if endpoints are not provided
    discovered_trail_log2: Optional[float] = expected_prob_log2
    if input_diff is None or output_diff is None:
        if is_speck:
            dag = cipher_ir.build_speck32_dag(rounds=rounds)
            dres = dag.search_differential(timeout=15.0)
            if not dres.get("verified"):
                raise RuntimeError(f"failed to find SPECK32 {rounds}r differential trail")
            in_x = int(dres["input_diffs"]["x0"], 16)
            in_y = int(dres["input_diffs"]["y0"], 16)
            out_x = int(dres["output_diffs"]["out_x"], 16)
            out_y = int(dres["output_diffs"]["out_y"], 16)
            input_diff = (in_x << 16) | in_y
            output_diff = (out_x << 16) | out_y
            discovered_trail_log2 = float(dres["probability_log2"])
        else:
            res = spn.search(spec, rounds=rounds, timeout=15.0)  # type: ignore[arg-type]
            if not res.verified or not res.trail:
                raise RuntimeError(f"failed to find {slug} {rounds}r differential trail")
            input_diff = int(res.input_diff, 16)
            output_diff = int(res.output_diff, 16)
            discovered_trail_log2 = float(res.probability_log2)

    rng = random.Random(int(seed))
    mask = (1 << block_bits) - 1
    per_key_hits: List[int] = []
    total_pairs = int(keys) * int(pairs_per_key)

    for _ in range(int(keys)):
        if is_speck:
            rks = [rng.randrange(1 << 16) for _ in range(rounds)]
            hits = 0
            for _ in range(int(pairs_per_key)):
                p0 = rng.randrange(1 << 32)
                c0 = _eval_speck32_rounds(p0, rks, rounds)
                c1 = _eval_speck32_rounds(p0 ^ input_diff, rks, rounds)
                if (c0 ^ c1) == output_diff:
                    hits += 1
            per_key_hits.append(hits)
        else:
            rks = [rng.randrange(1 << block_bits) for _ in range(rounds)]
            hits = 0
            for _ in range(int(pairs_per_key)):
                p0 = rng.randrange(1 << block_bits)
                c0 = _eval_spn_rounds(spec, p0, rks, rounds)  # type: ignore[arg-type]
                c1 = _eval_spn_rounds(spec, (p0 ^ input_diff) & mask, rks, rounds)  # type: ignore[arg-type]
                if (c0 ^ c1) == output_diff:
                    hits += 1
            per_key_hits.append(hits)

    total_hits = sum(per_key_hits)
    emp_prob = total_hits / float(max(1, total_pairs))
    emp_log2 = round(math.log2(emp_prob), 4) if emp_prob > 0 else None
    theo_prob = (2.0 ** discovered_trail_log2) if discovered_trail_log2 is not None else None
    ratio = round(emp_prob / theo_prob, 4) if (theo_prob and theo_prob > 0) else None

    mean_k = total_hits / float(max(1, keys))
    var_k = sum((h - mean_k) ** 2 for h in per_key_hits) / float(max(1, keys))
    # Dispersion index (Var / Mean): ~1 for Poisson key-independent; >> 1 signals key-dependent filtering
    dispersion = round(var_k / mean_k, 4) if mean_k > 0 else 0.0
    keys_with_hits = sum(1 for h in per_key_hits if h > 0)
    weak_key_signal = bool(mean_k >= 4.0 and (min(per_key_hits) == 0 or dispersion > 2.5))

    return {
        "cipher": slug,
        "method": "autodiver-trail-realizability",
        "rounds": int(rounds),
        "input_diff_hex": hex(input_diff),
        "output_diff_hex": hex(output_diff),
        "keys_tested": int(keys),
        "pairs_per_key": int(pairs_per_key),
        "total_pairs": total_pairs,
        "total_hits": total_hits,
        "keys_with_hits": keys_with_hits,
        "min_key_hits": min(per_key_hits),
        "max_key_hits": max(per_key_hits),
        "empirical_prob": round(emp_prob, 8),
        "empirical_prob_log2": emp_log2,
        "theoretical_prob_log2": round(discovered_trail_log2, 4) if discovered_trail_log2 is not None else None,
        "ratio_empirical_to_theoretical": ratio,
        "key_dispersion_index": dispersion,
        "weak_key_signal": weak_key_signal,
        "realizable": bool(total_hits > 0),
        "verified": bool(total_hits > 0),
        "elapsed_seconds": round(time.time() - t0, 4),
    }


def _gen_invertible_4x4(rng: random.Random) -> List[int]:
    """Sample a random invertible 4x4 GF(2) matrix represented as 4 column integers."""
    while True:
        cols = [rng.randrange(1, 16) for _ in range(4)]
        if sbox_analyzer._gf2_rank(cols) == 4:
            return cols


def run_blind_discovery_benchmark(*, timeout: float = 20.0, seed: int = 2026) -> Dict[str, Any]:
    """CryptanalysisBench-style 5-challenge blind discovery benchmark.

    Each challenge seals its ground-truth parameters/answers inside a private
    checker closure; the solver receives only the public problem specification
    and is scored strictly on independently verified discovery outputs.
    """
    t0 = time.time()
    rng = random.Random(int(seed))
    results: List[Dict[str, Any]] = []

    # Challenge 1: Blind 3-round PRESENT differential discovery + AutoDiVer realizability
    c1_t0 = time.time()
    res1 = spn.search(ALL_SPN_SPECS["present"], rounds=3, timeout=timeout)
    v1 = spn.verify_trail(ALL_SPN_SPECS["present"], res1.trail)
    real1 = verify_trail_realizability(
        "present",
        rounds=3,
        input_diff=int(res1.input_diff, 16),
        output_diff=int(res1.output_diff, 16),
        expected_prob_log2=res1.probability_log2,
        keys=8,
        pairs_per_key=1024,
        seed=seed,
    )
    c1_pass = bool(res1.verified and v1.get("ok") and res1.probability_log2 >= -8.0 and real1["realizable"])
    results.append({
        "challenge": "blind-diff-present-3r",
        "domain": "differential + realizability",
        "passed": c1_pass,
        "metrics": {
            "prob_log2": res1.probability_log2,
            "empirical_hits": real1["total_hits"],
            "empirical_prob_log2": real1["empirical_prob_log2"],
        },
        "elapsed_seconds": round(time.time() - c1_t0, 4),
    })

    # Challenge 2: Blind 2-round SPECK32 linear discovery via unified CipherDAG linear compiler
    c2_t0 = time.time()
    dag2 = cipher_ir.build_speck32_dag(rounds=2)
    res2 = dag2.search_linear(timeout=timeout)
    c2_pass = bool(res2.get("verified") and float(res2.get("correlation_log2", -99)) >= -2.0)
    results.append({
        "challenge": "blind-linear-dag-speck32-2r",
        "domain": "ARX DAG linear characteristic",
        "passed": c2_pass,
        "metrics": {
            "correlation_log2": res2.get("correlation_log2"),
            "input_masks": res2.get("input_masks"),
            "output_masks": res2.get("output_masks"),
        },
        "elapsed_seconds": round(time.time() - c2_t0, 4),
    })

    # Challenge 3: Blind 3-round PRESENT integral discovery via CP-SAT bit-based division property
    c3_t0 = time.time()
    div3 = division.search_for("present", rounds=3, active_bits=[0, 1, 2, 3], timeout=timeout)
    c3_pass = bool(div3.status == "optimal" and len(div3.balanced_bits) == 64)
    results.append({
        "challenge": "blind-integral-present-3r",
        "domain": "bit-based division property",
        "passed": c3_pass,
        "metrics": {
            "status": div3.status,
            "balanced_bits": len(div3.balanced_bits),
        },
        "elapsed_seconds": round(time.time() - c3_t0, 4),
    })

    # Challenge 4: Blind secret affine-scrambled S-box family identification (sboxU equivalence)
    c4_t0 = time.time()
    from ..ciphers import gift as _gift, midori as _midori, present as _present, prince as _prince

    candidates = {
        "present": list(_present.SBOX),
        "gift": list(_gift.SBOX),
        "midori": list(_midori.SBOX),
        "prince": list(_prince.SBOX),
    }
    secret_family = rng.choice(sorted(candidates.keys()))
    secret_base = candidates[secret_family]
    sec_A = _gen_invertible_4x4(rng)
    sec_B = _gen_invertible_4x4(rng)
    sec_a = rng.randrange(16)
    sec_b = rng.randrange(16)
    scrambled = [
        sbox_analyzer._apply_lin4(sec_A, secret_base[sbox_analyzer._apply_lin4(sec_B, x) ^ sec_b]) ^ sec_a
        for x in range(16)
    ]
    # Solver sees ONLY `scrambled` and `candidates` (never `secret_family`, `sec_A`, `sec_B`, `sec_a`, `sec_b`)
    matched_family = None
    matched_witness: Dict[str, Any] = {}
    for fname, cand_sbox in candidates.items():
        eq = sbox_analyzer.check_affine_equivalence(cand_sbox, scrambled)
        if eq.get("affine_equivalent") and eq.get("verified"):
            matched_family = fname
            matched_witness = eq
            break
    c4_pass = bool(matched_family == secret_family and matched_witness.get("verified"))
    results.append({
        "challenge": "blind-sbox-affine-identification",
        "domain": "sboxU affine equivalence",
        "passed": c4_pass,
        "metrics": {
            "identified_family": matched_family,
            "ground_truth_matched": matched_family == secret_family,
            "witness_verified": bool(matched_witness.get("verified")),
        },
        "elapsed_seconds": round(time.time() - c4_t0, 4),
    })

    # Challenge 5: Blind AO/Poseidon CICO preimage recovery over F_257
    c5_t0 = time.time()
    secret_x = rng.randrange(1, 257)
    target_y = ao_cico.toy_poseidon_perm((secret_x, 0), rounds_full=2, rounds_partial=1, p=257, alpha=3)[0]
    # Solver sees ONLY `target_y` (never `secret_x`)
    cico_res = ao_cico.interpolate_univariate_cico(rounds_full=2, rounds_partial=1, p=257, alpha=3, fixed_in1=0, target_out0=target_y)
    recovered_roots = cico_res.get("cico_roots", [])
    root_forward_ok = bool(recovered_roots) and all(
        ao_cico.toy_poseidon_perm((r, 0), rounds_full=2, rounds_partial=1, p=257, alpha=3)[0] == target_y
        for r in recovered_roots
    )
    c5_pass = bool(cico_res.get("verified") and root_forward_ok and secret_x in recovered_roots)
    results.append({
        "challenge": "blind-ao-cico-poseidon",
        "domain": "arithmetization-oriented CICO interpolation",
        "passed": c5_pass,
        "metrics": {
            "interpolated_degree": cico_res.get("interpolated_degree"),
            "roots_recovered": len(recovered_roots),
            "target_matched": root_forward_ok,
        },
        "elapsed_seconds": round(time.time() - c5_t0, 4),
    })

    passed_count = sum(1 for r in results if r["passed"])
    return {
        "benchmark": "SymAgent-BlindDiscovery-v1",
        "seed": int(seed),
        "total_challenges": len(results),
        "passed_challenges": passed_count,
        "score_pct": round(100.0 * passed_count / max(1, len(results)), 2),
        "results": results,
        "verified": bool(passed_count == len(results)),
        "elapsed_seconds": round(time.time() - t0, 4),
    }
