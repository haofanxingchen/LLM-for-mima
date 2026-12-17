"""Black-box 10-round AES-128 method-combination campaign (negative-result audit).

Boundary
--------
This module is a **research campaign and feasibility audit**, not a new
cryptanalytic break.  It targets standard single-key, black-box AES-128:
no fault injection, no related keys, no side channels, no white-box or
implementation-specific oracle.  After enumerating the published attack
families and the plausible combinations, and after running bounded local
probes, the campaign finds **no practical black-box 10-round AES-128 key
recovery**.  The best published single-key full-round attack remains the
biclique family at about ``2^126`` time (versus ``2^128`` brute force).

What is actually executed locally
---------------------------------
* Full 10-round integral balance probe (256 chosen plaintexts per trial:
  expected random-like, no balanced byte; the 3-round Square property does
  not extend to 10 rounds).
* Full 10-round wide-trail active-S-box CP-SAT search (structural lower
  bound / feasible trail, not a differential probability and not key
  recovery; known 10-round lower bound is 55 active S-boxes).
* Small-scale local-inversion cycle experiments for the August 2026 preprint
  arXiv:2608.22904, plus a black-box leaf-call audit showing that ``fast
  powering'' of a squared-map code tree still evaluates ``F`` ``2^k`` times
  and therefore does not give polynomial-time full-key verification.

These probes are useful sanity checks and reproducible negative evidence;
none of them recovers a 10-round key.  Claims from fault-model DFA,
related-key attacks, white-box/side-channel/neural attacks are deliberately
excluded from the black-box model and listed only in ``excluded_methods``.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import aes_active, aes_integral, aes_local_inversion

FULL_ROUNDS = 10
PRACTICAL_BUDGET_LOG2 = 40.0
CAMPAIGN_DATE = "2026-12-17"


def _budget_gap(*, time_log2: Optional[float], data_log2: Optional[float],
                budget: float = PRACTICAL_BUDGET_LOG2) -> Optional[float]:
    """Bits by which the known cost exceeds an explicit research budget.

    This is a transparent heuristic threshold (about 2^40 data and 2^40
    time units on one modest workstation/cluster), not a formal definition
    of practicality and not a security lower bound.  Note that time units
    can be encryptions, additions, online encryptions, etc., so callers
    must read ``units`` alongside the number.
    """
    margins = []
    if time_log2 is not None:
        margins.append(float(time_log2) - budget)
    if data_log2 is not None:
        margins.append(float(data_log2) - budget)
    return round(max(margins), 4) if margins else None


def methods_considered() -> List[Dict[str, Any]]:
    """Black-box single-key methods and their best published AES-128 status."""
    rows: List[Dict[str, Any]] = [
        {
            "id": "square_integral_partial_sums_fft",
            "name": "Square/integral + partial sums + FFT",
            "family": "integral",
            "blackbox_single_key": True,
            "best_aes128_rounds": 6,
            "best_aes128": {
                "time_log2": 46.4,
                "time_units": "additions",
                "data_log2": 33.0,
                "memory_log2": None,
                "source": "Dunkelman et al., EUROCRYPT 2024 (ePrint 2023/1659)",
            },
            "best_other_variants": [],
            "reaches_full_10_aes128": False,
            "practical_full_10_aes128": False,
            "source": "ePrint 2023/1659; Zeng-Tian, IET Information Security 2025 (no classical integral distinguisher for 5+ rounds)",
            "boundary": (
                "Best local runnable attack is 4-round Square key recovery. "
                "Partial sums + FFT extends the literature attack to 6 rounds "
                "with 2^33 chosen plaintexts and 2^46.4 additions; no known "
                "classical integral path reaches 10 rounds."
            ),
        },
        {
            "id": "mixture_differential",
            "name": "Mixture differential / integral-mixture combination",
            "family": "mixture-differential",
            "blackbox_single_key": True,
            "best_aes128_rounds": 6,
            "best_aes128": {
                "time_log2": 70.74,
                "time_units": "6-round AES-128 encryptions",
                "data_log2": 22.88,
                "memory_log2": None,
                "source": "Yang-Tian, Designs Codes and Cryptography 2026 (DOI 10.1007/s10623-026-01868-0)",
            },
            "best_other_variants": [
                {
                    "variant": "AES-192/256",
                    "rounds": 7,
                    "data_log2": 23.25,
                    "time_log2": 137.36,
                    "time_units": "encryptions",
                    "source": "Yang-Tian, DCC 2026",
                }
            ],
            "reaches_full_10_aes128": False,
            "practical_full_10_aes128": False,
            "source": "Bar-On et al., CRYPTO 2018 (5-round 2^21.5 key recovery); Yang-Tian DCC 2026",
            "boundary": (
                "Best 5-round key recovery is 2^21.5 data/time/memory; the "
                "extended 4-round mixture distinguisher reaches 6 rounds "
                "(2^22.88 data, 2^70.74 time) and 7 rounds for AES-192/256. "
                "It does not reach 8-10 rounds of AES-128."
            ),
        },
        {
            "id": "boomerang_retracing_truncated",
            "name": "Boomerang (retracing + truncated) / mixture",
            "family": "boomerang",
            "blackbox_single_key": True,
            "best_aes128_rounds": 6,
            "best_aes128": {
                "time_log2": 61.0,
                "time_units": "encryptions / 128-bit blocks",
                "data_log2": 57.0,
                "memory_log2": 33.0,
                "source": "Bariant et al., ePrint 2024/977",
            },
            "best_other_variants": [],
            "reaches_full_10_aes128": False,
            "practical_full_10_aes128": False,
            "source": "ePrint 2024/977",
            "boundary": "Best 6-round AES-128 boomerang attack; data 2^57 and time 2^61; not a 10-round attack.",
        },
        {
            "id": "impossible_polytopic",
            "name": "Impossible polytopic (AES-192/256)",
            "family": "impossible-differential",
            "blackbox_single_key": True,
            "best_aes128_rounds": None,
            "best_aes128": None,
            "best_other_variants": [
                {
                    "variant": "AES-192",
                    "rounds": 7,
                    "data_log2": 16.0,
                    "time_log2": 176.0,
                    "memory_log2": 152.39,
                    "source": "Jiao et al., ePrint 2026/1963",
                },
                {
                    "variant": "AES-256",
                    "rounds": 8,
                    "data_log2": 24.0,
                    "time_log2": 232.0,
                    "memory_log2": 241.04,
                    "source": "Jiao et al., ePrint 2026/1963",
                },
            ],
            "reaches_full_10_aes128": False,
            "practical_full_10_aes128": False,
            "source": "ePrint 2026/1963",
            "boundary": (
                "Published impossible-polytopic results are 7-round AES-192 "
                "and 8-round AES-256; no 10-round black-box key recovery and "
                "not an AES-128 10-round result."
            ),
        },
        {
            "id": "ds_mitm_cross_ratio",
            "name": "DS-MITM + cross-ratio + key-dependent sieve",
            "family": "meet-in-the-middle",
            "blackbox_single_key": True,
            "best_aes128_rounds": 7,
            "best_aes128": {
                "time_log2": 92.4,
                "time_units": "online 7-round AES-128 encryptions (offline 2^96.6)",
                "data_log2": 97.0,
                "memory_log2": 92.0,
                "source": "Bao et al., ePrint 2026/1549 (improves Derbez-Fouque-Jean EUROCRYPT 2013)",
            },
            "best_other_variants": [
                {
                    "variant": "AES-192",
                    "rounds": 9,
                    "data_log2": 121.0,
                    "time_log2": 187.5,
                    "memory_log2": 185.0,
                    "source": "Li-Jia-Wang, FSE 2014",
                },
                {
                    "variant": "AES-256",
                    "rounds": 9,
                    "data_log2": 120.0,
                    "time_log2": 203.0,
                    "memory_log2": 203.0,
                    "source": "Derbez-Fouque-Jean, EUROCRYPT 2013 (ePrint 2012/477)",
                },
                {
                    "variant": "AES-256",
                    "rounds": 10,
                    "data_log2": 105.0,
                    "time_log2": 253.2,
                    "memory_log2": 189.0,
                    "source": "Lu-Zhou, Designs Codes and Cryptography 92:957-973 (2024)",
                },
            ],
            "reaches_full_10_aes128": False,
            "practical_full_10_aes128": False,
            "source": "ePrint 2026/1549; ePrint 2012/477; Lu-Zhou DCC 2024",
            "boundary": (
                "Best AES-128 MITM reaches 7/10 rounds with 2^97 data and "
                "2^92.4 online time; AES-192/256 reach 9/12 and 9-10/14 rounds "
                "at 2^105-2^253 complexity. Variant-specific results are not "
                "10-round AES-128 key recovery."
            ),
        },
        {
            "id": "biclique",
            "name": "Biclique cryptanalysis (full-round single-key reference)",
            "family": "biclique",
            "blackbox_single_key": True,
            "best_aes128_rounds": 10,
            "best_aes128": {
                "time_log2": 126.18,
                "time_units": "full 10-round AES-128 encryptions",
                "data_log2": 88.0,
                "memory_log2": 8.0,
                "source": "Bogdanov-Khovratovich-Rechberger, ASIACRYPT 2011 (ePrint 2011/449)",
            },
            "best_other_variants": [],
            "reaches_full_10_aes128": True,
            "practical_full_10_aes128": False,
            "source": "ePrint 2011/449; Tao-Wu ACISP 2015; ePrint 2014/932",
            "boundary": (
                "Only published single-key family reaching all 10/10 rounds "
                "faster than brute force: 2^126.18 time / 2^88 data / 2^8 memory. "
                "Tao-Wu (ACISP 2015) give 2^126.01 time with 2^72 data; the "
                "full-codebook variant in ePrint 2014/932 reaches 2^125.56 time. "
                "All are theoretical, only ~1.8-2.4 bits below 2^128, and not practical."
            ),
        },
        {
            "id": "local_inversion_cycle",
            "name": "Local inversion / cycle finding (arXiv:2608.22904)",
            "family": "local-inversion",
            "blackbox_single_key": True,
            "best_aes128_rounds": None,
            "best_aes128": None,
            "best_other_variants": [],
            "reaches_full_10_aes128": False,
            "practical_full_10_aes128": False,
            "source": "Sule-Telangi, arXiv:2608.22904v2 (2026-08)",
            "boundary": (
                "Preprint claims partial-key cycle recovery up to 80 unknown bits "
                "(48 bits known) and extrapolates to full 128 bits via a 10-bit "
                "period search and 'fast powering'. Our audit: partial-key "
                "experiments leave 48-64 key bits known (not full AES); full "
                "128-bit cycle finding needs ~2^64 sequential black-box calls, "
                "a random-map start is cyclic only with probability ~2^-64, and "
                "evaluating F^(2^k) from squared code still takes 2^k leaf calls. "
                "No full-key recovery is validated or implemented."
            ),
        },
        {
            "id": "algebraic_sat",
            "name": "Algebraic / SAT / MILP equation solving",
            "family": "algebraic",
            "blackbox_single_key": True,
            "best_aes128_rounds": None,
            "best_aes128": None,
            "best_other_variants": [],
            "reaches_full_10_aes128": False,
            "practical_full_10_aes128": False,
            "source": "No published full 10-round AES-128 key recovery below 2^126.18 is known",
            "boundary": (
                "Planning/research direction only: full 10-round AES equation "
                "systems have enormous degree/state and no demonstrated key "
                "recovery near practical complexity in the literature checked."
            ),
        },
    ]
    for row in rows:
        best = row.get("best_aes128")
        if best:
            row["budget_gap_bits"] = _budget_gap(
                time_log2=best.get("time_log2"), data_log2=best.get("data_log2")
            )
            row["budget_note"] = (
                f"budget={PRACTICAL_BUDGET_LOG2}^2 log2 heuristic; time unit="
                f"{best.get('time_units')}"
            )
        else:
            row["budget_gap_bits"] = None
            row["budget_note"] = None
    return rows


def excluded_non_blackbox_methods() -> List[Dict[str, Any]]:
    """Methods that reach high rounds only under a different oracle/model."""
    return [
        {
            "id": "fault_dfa",
            "name": "Single-bit fault DFA (platform runs 10/10 AES-128)",
            "blackbox_single_key": False,
            "rounds": 10,
            "model": "fault-injection model at final-round SubBytes input",
            "reason": (
                "Requires 80 faulty ciphertexts from chosen single-bit faults; "
                "recovers the full 10-round key only in that fault model. "
                "Platform experiment #126; NOT a black-box break, excluded from "
                "black-box combination counting."
            ),
        },
        {
            "id": "related_key",
            "name": "Related-key differential/MITM attacks",
            "blackbox_single_key": False,
            "rounds": 13,
            "model": "related-key oracle (e.g. AES-256 13/14 rounds, ePrint 2009/317 and successors)",
            "reason": "Attackers cannot choose related keys in the standard single-key black-box model; excluded.",
        },
        {
            "id": "whitebox_sidechannel_neural",
            "name": "White-box / side-channel / neural or DNN-implementation attacks",
            "blackbox_single_key": False,
            "rounds": None,
            "model": "implementation-specific (lookup tables, cache/timing/power traces, real-valued DNN or restricted distribution)",
            "reason": "Does not break standard Boolean AES-128 as a black box; excluded.",
        },
        {
            "id": "ciphertext_only_language_model",
            "name": "Ciphertext-only truncated differential under ASCII-English assumption",
            "blackbox_single_key": False,
            "rounds": 6,
            "model": "non-uniform plaintext distribution assumption (ePrint 2026/1637)",
            "reason": "Not a generic chosen/known-plaintext black-box attack on arbitrary plaintexts; excluded from generic 10-round claims.",
        },
    ]


def combination_attempts() -> List[Dict[str, Any]]:
    """Concrete combinations tried in the campaign and their outcomes."""
    attempts: List[Dict[str, Any]] = [
        {
            "id": "integral_plus_partial_sums_fft",
            "components": ["Square/integral", "partial sums", "FFT"],
            "name": "Integral Square + partial sums + FFT + extra recovery rounds",
            "rounds_reached_aes128": 6,
            "time_log2": 46.4,
            "time_units": "additions",
            "data_log2": 33.0,
            "outcome": (
                "Extends the locally runnable 4-round Square attack to the "
                "published 6-round AES-128 attack (2^33 CP, 2^46.4 additions); "
                "cannot be pushed to 10 rounds because the classical integral "
                "property is proven non-existent for 5+ rounds and no key-"
                "recovery filters close the remaining four rounds."
            ),
            "practical_full_10_aes128": False,
        },
        {
            "id": "mixture_plus_integral_multiple_of_8",
            "components": ["mixture differential", "extended 4-round distinguisher", "multiple-of-8"],
            "name": "Mixture differential + integral + multiple-of-8 reinterpretation",
            "rounds_reached_aes128": 6,
            "time_log2": 70.74,
            "time_units": "6-round AES-128 encryptions",
            "data_log2": 22.88,
            "outcome": (
                "Produces the best low-data 5-round key recovery (2^21.5) and "
                "a 6-round AES-128 attack (2^22.88 data, 2^70.74 time); reaches "
                "7 rounds only for AES-192/256. Does not approach 10 rounds."
            ),
            "practical_full_10_aes128": False,
        },
        {
            "id": "boomerang_plus_mixture_truncated",
            "components": ["boomerang retracing", "truncated differential", "mixture"],
            "name": "Boomerang + truncated differential + mixture",
            "rounds_reached_aes128": 6,
            "time_log2": 61.0,
            "time_units": "encryptions / 128-bit blocks",
            "data_log2": 57.0,
            "outcome": "Best 6-round AES-128 boomerang bound: 2^57 data, 2^61 time, 2^33 memory. Stalls at 6 rounds.",
            "practical_full_10_aes128": False,
        },
        {
            "id": "impossible_polytopic_plus_mitm",
            "components": ["impossible polytopic", "MITM stitching"],
            "name": "Impossible polytopic + MITM stitching",
            "rounds_reached_aes128": None,
            "time_log2": 176.0,
            "time_units": "encryptions (AES-192 7-round record)",
            "data_log2": 16.0,
            "outcome": (
                "Improves low-data records to 7-round AES-192 (2^16 CP) and "
                "8-round AES-256 (2^24 CP), but does not give a 10-round AES-128 "
                "or 10-round AES-192/256 attack; stitching with MITM is not "
                "established to close the missing rounds."
            ),
            "practical_full_10_aes128": False,
        },
        {
            "id": "ds_mitm_cross_ratio_sieve",
            "components": ["DS-MITM", "cross-ratio", "key-dependent sieve", "key schedule"],
            "name": "DS-MITM + cross-ratio + key-dependent sieve / key schedule",
            "rounds_reached_aes128": 7,
            "time_log2": 92.4,
            "time_units": "online 7-round AES-128 encryptions (offline 2^96.6)",
            "data_log2": 97.0,
            "outcome": (
                "Best AES-128 MITM is 7/10 rounds (2^97 data, 2^92.4 online "
                "encryptions, 2^92 memory). Same family reaches 9-round AES-192/256 "
                "and 10-round AES-256 at 2^105-2^253 cost, but no 10-round AES-128 "
                "instance exists; three-round gap remains."
            ),
            "practical_full_10_aes128": False,
        },
        {
            "id": "biclique_plus_mitm_partial_matching",
            "components": ["biclique", "MITM matching", "partial matching"],
            "name": "Biclique + MITM/partial-matching improvements",
            "rounds_reached_aes128": 10,
            "time_log2": 126.18,
            "time_units": "full 10-round AES-128 encryptions",
            "data_log2": 88.0,
            "outcome": (
                "Only full 10/10 round path: ePrint 2011/449 gives 2^126.18 "
                "time/2^88 data/2^8 memory; Tao-Wu 2015 gives 2^126.01 time/2^72 "
                "data; full-codebook biclique class reaches 2^125.56 time. "
                "The speed-up over 2^128 brute force is only ~1.8-2.4 bits; "
                "practical black-box break remains impossible."
            ),
            "practical_full_10_aes128": False,
        },
        {
            "id": "local_inversion_plus_filters",
            "components": ["local inversion cycle finding", "integral/MITM candidate filtering"],
            "name": "Local inversion / cycle finding + integral/MITM candidate filtering",
            "rounds_reached_aes128": None,
            "time_log2": 64.0,
            "time_units": "sequential black-box AES calls (expected cycle search only)",
            "data_log2": 0.0,
            "outcome": (
                "Audited preprint arXiv:2608.22904. Partial-key experiments "
                "assume 48-64 key bits known; small-scale replication recovers "
                "the key only on the rare periodic (cyclic-start) fraction and "
                "sees mostly quasi-periodic failures. Full 128-bit cycle search "
                "expects ~2^64 sequential AES calls, and 'fast powering' still "
                "costs 2^k leaf calls; filtering cannot repair a missing preimage."
            ),
            "practical_full_10_aes128": False,
        },
        {
            "id": "algebraic_sat_plus_integral",
            "components": ["algebraic/SAT", "integral constraints"],
            "name": "Algebraic/SAT equations + integral constraints",
            "rounds_reached_aes128": None,
            "time_log2": None,
            "data_log2": None,
            "outcome": (
                "No published full 10-round AES-128 key recovery near practical "
                "complexity; equation-system probing is planning-only in this "
                "campaign and produced no break."
            ),
            "practical_full_10_aes128": False,
        },
    ]
    for row in attempts:
        row["budget_gap_bits"] = _budget_gap(
            time_log2=row.get("time_log2"), data_log2=row.get("data_log2")
        )
    return attempts


def _integral_probe(*, trials: int, seed: int) -> Dict[str, Any]:
    result = aes_integral.distinguish(
        rounds=FULL_ROUNDS, trials=trials, seed=seed, full_rounds=True,
        variant="AES-128",
    )
    return {
        "probe": "full-round integral balance",
        "rounds": FULL_ROUNDS,
        "trials": int(trials),
        "data_per_trial": 256,
        "status": result.get("status"),
        "balanced_bytes_count": result.get("balanced_bytes_count"),
        "balanced_bytes": result.get("balanced_bytes"),
        "verified": bool(result.get("verified")),
        "solve_seconds": result.get("solve_seconds"),
        "model_boundary": (
            "Empirical full 10-round integral-balance probe only; no balanced "
            "byte is expected. Not a distinguisher or key recovery."
        ),
    }


def _active_probe(*, timeout: float, workers: int) -> Dict[str, Any]:
    result = aes_active.search(
        FULL_ROUNDS, timeout=float(timeout), workers=int(workers),
        method="differential",
    )
    data = result.as_dict()
    return {
        "probe": "full-round wide-trail active S-boxes",
        "rounds": FULL_ROUNDS,
        "engine": "cpsat-active",
        "status": data.get("status"),
        "active_sboxes": data.get("active_sboxes"),
        "verified": bool(data.get("verified")),
        "verification": data.get("verification"),
        "solve_seconds": data.get("solve_seconds"),
        "timeout_seconds": float(timeout),
        "optimality_proved": data.get("status") == "optimal",
        "model_boundary": (
            "Active-byte/wide-trail structural model only (10-round lower bound "
            "55 in the literature; this run returns feasible candidate and may "
            "not prove optimality within timeout). Not a differential "
            "probability, not a distinguisher, not key recovery."
        ),
    }


def _local_inversion_probe(*, bits: Sequence[int], trials: int, seed: int) -> Dict[str, Any]:
    runs: List[Dict[str, Any]] = []
    for n in bits:
        t0 = time.time()
        res = aes_local_inversion.analyze_state_map(
            int(n), seed=int(seed) + int(n), trials=int(trials),
            max_steps=200000,
        )
        runs.append({
            "unknown_bits": int(n),
            "n_known_key_bits": 128 - int(n),
            "trials": res["trials"],
            "periodic_trials": res["periodic_trials"],
            "quasi_periodic_trials": res["quasi_periodic_trials"],
            "timed_out_trials": res["timed_out_trials"],
            "recovered_key_matches": res["recovered_key_matches"],
            "periodic_fraction": res["periodic_fraction"],
            "median_period": res["median_period"],
            "expected_random_mapping_cycle_log2": res["expected_random_mapping_cycle_log2"],
            "expected_random_mapping_cyclic_fraction_log2": res["expected_random_mapping_cyclic_fraction_log2"],
            "elapsed_seconds": round(time.time() - t0, 4),
            "model_boundary": (
                f"Partial-key model: {int(n)} unknown bits, {128 - int(n)} master-key "
                "bits known; not a full AES-128 key recovery experiment."
            ),
        })
    return {
        "probe": "small-scale local inversion / cycle finding audit",
        "paper": "arXiv:2608.22904 (Sule & Telangi, 2026-08)",
        "runs": runs,
        "cost_audit": aes_local_inversion.full_key_cost_audit(),
        "model_boundary": (
            "Partial-key cycle experiments and black-box cost audit only; "
            "does not validate a full 128-bit AES key recovery."
        ),
    }


def verify_campaign(result: Dict[str, Any]) -> Dict[str, Any]:
    """Independently check internal consistency and negative-result boundary."""
    checks: Dict[str, bool] = {}
    try:
        checks["rounds_full_10"] = (
            result.get("rounds") == FULL_ROUNDS
            and result.get("total_rounds") == FULL_ROUNDS
            and result.get("variant") == "AES-128"
        )
        checks["no_practical_break_claimed"] = result.get("practical_blackbox_break") is False
        checks["no_key_claimed"] = (
            result.get("blackbox_key_recovered") is False
            and not result.get("recovered_key_hex")
        )
        boundary = str(result.get("model_boundary") or "").lower()
        checks["model_boundary"] = (
            "black-box" in boundary
            and "no practical" in boundary
            and "not a break" in boundary
        )
        methods = result.get("methods_considered") or []
        checks["methods_considered"] = len(methods) >= 7
        combos = result.get("combination_attempts") or []
        checks["combinations_recorded"] = len(combos) >= 7
        checks["no_combination_claims_practical_break"] = all(
            item.get("practical_full_10_aes128") is False for item in combos
        )
        excluded = result.get("excluded_methods") or []
        checks["excluded_models_marked"] = bool(excluded) and all(
            item.get("blackbox_single_key") is False for item in excluded
        )
        probes = result.get("local_probes") or {}
        integral = probes.get("full_round_integral") or {}
        checks["integral_probe_no_balance"] = (
            integral.get("status") == "no_balance"
            and int(integral.get("balanced_bytes_count") or 0) < 16
            and integral.get("rounds") == FULL_ROUNDS
        )
        active = probes.get("wide_trail") or {}
        checks["wide_trail_probe_verified"] = (
            active.get("verified") is True
            and active.get("active_sboxes") == 55
            and active.get("rounds") == FULL_ROUNDS
        )
        local = probes.get("local_inversion") or {}
        runs = local.get("runs") or []
        checks["local_inversion_probe_consistent"] = bool(runs) and all(
            (run.get("periodic_trials", -1) + run.get("quasi_periodic_trials", -1)
             + run.get("timed_out_trials", -1)) == run.get("trials")
            and run.get("recovered_key_matches") == run.get("periodic_trials")
            for run in runs
        )
        cost = local.get("cost_audit") or {}
        checks["local_inversion_cost_audit"] = (
            cost.get("fast_powering_is_not_black_box_shortcut") is True
            and cost.get("practical_black_box_10_round_break") is False
            and cost.get("full_128_expected_sequential_aes_calls_log2") == 64.0
        )
    except Exception as exc:  # pragma: no cover - defensive verification path
        return {"ok": False, "checks": checks, "message": f"verification exception: {exc}"}
    ok = all(checks.values())
    return {
        "ok": ok,
        "checks": checks,
        "message": (
            "campaign internal checks passed: no practical black-box 10-round AES-128 "
            "key recovery found; all local probes consistent"
            if ok else "one or more campaign checks failed"
        ),
    }


def run_campaign(
    rounds: int = 10,
    *,
    seed: int = 0,
    active_timeout: float = 3.0,
    active_workers: int = 2,
    integral_trials: int = 2,
    local_inversion_bits: Sequence[int] = (8, 12, 16, 20, 24),
    local_inversion_trials: int = 30,
) -> Dict[str, Any]:
    """Run the bounded black-box 10-round AES-128 method-combination campaign."""
    if int(rounds) != FULL_ROUNDS:
        raise ValueError("blackbox campaign targets full 10-round AES-128 only")
    t0 = time.time()
    methods = methods_considered()
    combos = combination_attempts()
    excluded = excluded_non_blackbox_methods()
    integral_probe = _integral_probe(trials=int(integral_trials), seed=int(seed))
    active_probe = _active_probe(timeout=float(active_timeout), workers=int(active_workers))
    li_probe = _local_inversion_probe(
        bits=local_inversion_bits, trials=int(local_inversion_trials),
        seed=int(seed),
    )
    best_known = {
        "attack": "Biclique (Bogdanov-Khovratovich-Rechberger, ePrint 2011/449)",
        "variant": "AES-128",
        "rounds": 10,
        "total_rounds": 10,
        "time_log2": 126.18,
        "time_units": "full 10-round AES-128 encryptions",
        "data_log2": 88.0,
        "memory_log2": 8.0,
        "speedup_over_bruteforce_bits": round(128.0 - 126.18, 4),
        "improved_variants": [
            {
                "source": "Tao-Wu, ACISP 2015 (DOI 10.1007/978-3-319-19962-7_3)",
                "time_log2": 126.01,
                "data_log2": 72.0,
                "note": "best published time among single-key biclique attacks with data < 2^128",
            },
            {
                "source": "Bogdanov et al., ePrint 2014/932 (full-codebook biclique class)",
                "time_log2": 125.56,
                "data_log2": 128.0,
                "note": "requires the full codebook; still theoretical and impractical",
            },
        ],
        "practical": False,
        "boundary": (
            "Full 10/10 rounds, single-key black-box; only ~1.8-2.4 bits below "
            "2^128 exhaustive search; not a practical break and not reproduced locally."
        ),
    }
    result: Dict[str, Any] = {
        "cipher": "aes",
        "variant": "AES-128",
        "method": "blackbox-campaign",
        "kind": "blackbox-campaign",
        "objective": "key-recovery",
        "rounds": FULL_ROUNDS,
        "total_rounds": FULL_ROUNDS,
        "status": "no_practical_blackbox_break",
        "verified": False,
        "practical_blackbox_break": False,
        "blackbox_key_recovered": False,
        "recovered_key_hex": None,
        "campaign_date": CAMPAIGN_DATE,
        "seed": int(seed),
        "practical_budget_log2_heuristic": PRACTICAL_BUDGET_LOG2,
        "best_known_blackbox": best_known,
        "methods_considered": methods,
        "combination_attempts": combos,
        "excluded_methods": excluded,
        "local_probes": {
            "full_round_integral": integral_probe,
            "wide_trail": active_probe,
            "local_inversion": li_probe,
        },
        "model_boundary": (
            "Single-key black-box AES-128 model (chosen/known plaintext, no faults, "
            "no related keys, no side channels, no white-box/neural implementation "
            "oracle). This campaign attempted method combinations for 10 rounds and "
            "found no practical black-box key-recovery attack; full 10-round AES-128 "
            "remains unbroken. No key was recovered; this is a negative research "
            "result, not a break."
        ),
        "conclusion": (
            "No practical black-box 10-round AES-128 key recovery was found. The "
            "only full-round single-key path is biclique at about 2^126 time "
            "(2^126.18 in the original 2011 reference; 2^126.01 with 2^72 data in "
            "Tao-Wu 2015; 2^125.56 only with the full codebook), far from practical. "
            "All other audited combinations stall at 6-7 rounds for AES-128 (with "
            "9-10 rounds only for AES-192/256 at 2^105-2^253 complexity), and the "
            "2026 local-inversion preprint does not establish full 128-bit recovery."
        ),
        "error": None,
        "probability_log2": None,
        "solve_seconds": None,
    }
    result["verification"] = verify_campaign(result)
    result["verified"] = bool(result["verification"]["ok"])
    result["solve_seconds"] = round(time.time() - t0, 3)
    return result


def to_markdown(result: Dict[str, Any]) -> str:
    """Human-readable Chinese summary for CLI output."""
    lines = [
        "# 黑盒 10 轮 AES-128 方法组合探索（负结果审计）",
        "",
        f"- 轮数：{result.get('rounds')}/{result.get('total_rounds')} 轮；模型：单密钥黑盒（无故障、无相关密钥、无侧信道/白盒）",
        f"- 状态：**{result.get('status')}**（verified={result.get('verified')}，practical_blackbox_break={result.get('practical_blackbox_break')}）",
        f"- 结论：{result.get('conclusion')}",
        f"- 边界：{result.get('model_boundary')}",
        "",
        "## 尝试的方法组合",
        "",
        "| 组合 | 覆盖 AES-128 轮数 | 时间 log2 | 数据 log2 | 是否实用 10 轮黑盒 |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for item in result.get("combination_attempts") or []:
        rounds = item.get("rounds_reached_aes128")
        lines.append(
            f"| {item.get('name')} | {rounds if rounds is not None else '-'} | "
            f"{item.get('time_log2') if item.get('time_log2') is not None else '-'} | "
            f"{item.get('data_log2') if item.get('data_log2') is not None else '-'} | "
            f"{item.get('practical_full_10_aes128')} |"
        )
    lines += [
        "",
        "## 本地探针",
        "",
    ]
    probes = result.get("local_probes") or {}
    integral = probes.get("full_round_integral") or {}
    lines.append(
        f"- 10 轮积分平衡探针：status={integral.get('status')}，"
        f"balanced_bytes={integral.get('balanced_bytes_count')}/16（无 10 轮积分区分器）"
    )
    active = probes.get("wide_trail") or {}
    lines.append(
        f"- 10 轮 wide-trail 活跃 S 盒探针：status={active.get('status')}，"
        f"active_sboxes={active.get('active_sboxes')}，verified={active.get('verified')}，"
        f"optimality_proved={active.get('optimality_proved')}（结构下界，不是密钥恢复）"
    )
    li = probes.get("local_inversion") or {}
    runs = li.get("runs") or []
    if runs:
        summary = "; ".join(
            f"n={r['unknown_bits']}: 周期成功 {r['periodic_trials']}/{r['trials']}，"
            f"准周期 {r['quasi_periodic_trials']}/{r['trials']}"
            for r in runs
        )
        lines.append(f"- 局部反演小规模复现（{li.get('paper')}）：{summary}")
    cost = li.get("cost_audit") or {}
    lines.append(
        f"- 局部反演全 128 位成本审计：预期 ~2^{cost.get('full_128_expected_sequential_aes_calls_log2')} "
        f"次顺序黑盒调用；fast-powering 不降低黑盒叶子调用次数；"
        f"practical_black_box_10_round_break={cost.get('practical_black_box_10_round_break')}"
    )
    lines += [
        "",
        "## 被排除的非黑盒模型",
        "",
    ]
    for item in result.get("excluded_methods") or []:
        lines.append(f"- {item.get('name')}：{item.get('reason')}")
    lines.append("")
    return "\n".join(lines)
