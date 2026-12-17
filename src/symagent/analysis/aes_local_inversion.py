"""Small-scale study of black-box local inversion / cycle finding on AES-128.

Motivation
----------
A 2026 arXiv preprint (Sule & Telangi, arXiv:2608.22904, "Black Box Cryptanalysis
of AES128") proposes treating key recovery as the local inversion problem
``F(x) = E_x(P) = C`` and iterating ``Y(k+1) = F(Y(k))`` from ``Y(0) = C``.
If the sequence returns to ``Y(0)`` after ``N`` steps, ``Y(N-1)`` is a
preimage/key (under injectivity) and recovers the unknown key bits.

This module provides a bounded, reproducible **small-scale** implementation of
the partial-known-key model (computing the cycle length for a small number of
unknown key bits) and a critical cost audit of the full 128-bit extension:

* for ``n`` unknown key bits the state map is a map on ``2^n`` states; the
  expected tail+cycle length of a random map is ``O(2^(n/2))`` AES calls,
  and a starting point is cyclic only with probability about
  ``sqrt(pi / (2^(n+1)))`` (mostly quasi-periodic orbits, as our small-scale
  trials show);
* the preprint's full-128-bit strategy checks candidate periods in a 10-bit
  window using "fast powering" of the iterated map.  For a black-box map,
  evaluating ``F^(2^i)(x)`` via a code tree still makes ``2^i`` leaf calls
  (the code for the squared map invokes ``F`` twice, etc.), so fast powering
  does not reduce the sequential black-box AES work.  Full 128-bit recovery
  therefore still needs ~``2^64`` sequential AES evaluations (and a period
  guarantee that is not established), not a practical black-box break.

The partial-key experiments are useful as a sanity check of the cycle-finding
idea but assume 128-n key bits are already known; they are NOT a full AES
attack and NOT a replacement for the rigorous CipherLab/SymAgent coverage.
"""

from __future__ import annotations

import random
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from Crypto.Cipher import AES


def key_from_state(state: bytes, known_key: bytes, unknown_bits: Sequence[int]) -> bytes:
    """Overlay bits ``unknown_bits`` of ``state`` onto ``known_key`` (LSB-first bit numbering)."""
    if len(state) != 16 or len(known_key) != 16:
        raise ValueError("state and known_key must be 16 bytes")
    key = bytearray(known_key)
    for bit_index in unknown_bits:
        if not 0 <= int(bit_index) < 128:
            raise ValueError("unknown bit indices must be in 0..127")
        byte_index = int(bit_index) // 8
        mask = 1 << (int(bit_index) % 8)
        if state[byte_index] & mask:
            key[byte_index] |= mask
        else:
            key[byte_index] &= ~mask
    return bytes(key)


def state_map(state: bytes, plaintext: bytes, known_key: bytes,
              unknown_bits: Sequence[int]) -> bytes:
    key = key_from_state(state, known_key, unknown_bits)
    return AES.new(key, AES.MODE_ECB).encrypt(plaintext)


def analyze_state_map(unknown_bits_count: int, *, seed: int = 0,
                      plaintext: Optional[bytes] = None,
                      max_steps: int = 200000,
                      trials: Optional[int] = None) -> Dict[str, Any]:
    """Run small-scale local-inversion cycle experiments on ``unknown_bits_count`` key bits.

    The unknown bits are the least-significant ``unknown_bits_count`` bits of
    the 128-bit master key; the other bits are assumed known (paper's partial
    key model).  One plaintext/ciphertext pair is used.
    """
    n = int(unknown_bits_count)
    if not 1 <= n <= 32:
        raise ValueError("small-scale study supports 1..32 unknown bits")
    rng = random.Random(int(seed))
    results: List[Dict[str, Any]] = []
    trial_count = int(trials) if trials is not None else min(200, max(10, 40000 // max(1, n)))
    for trial in range(trial_count):
        master = bytes(rng.randrange(256) for _ in range(16))
        unknown_bits = list(range(n))
        known_key = bytearray(master)
        for bit in unknown_bits:
            known_key[bit // 8] &= ~(1 << (bit % 8))
        known_key_bytes = bytes(known_key)
        pt = plaintext if plaintext is not None else bytes(rng.randrange(256) for _ in range(16))
        ct = AES.new(master, AES.MODE_ECB).encrypt(pt)

        # Iterate Y(k+1) = F(Y(k)), Y(0) = C; detect return to Y(0).
        current = ct
        seen: Dict[bytes, int] = {current: 0}
        step = 0
        periodic = False
        tail = None
        period = None
        predecessor = None
        last = None
        timed_out = False
        while step < max_steps:
            last = current
            current = state_map(current, pt, known_key_bytes, unknown_bits)
            step += 1
            if current == ct:
                periodic = True
                period = step
                predecessor = last
                break
            if current in seen:
                tail = seen[current]
                period = step - tail
                break
            seen[current] = step
        if not periodic and tail is None:
            timed_out = True
        entry: Dict[str, Any] = {
            "trial": trial,
            "unknown_bits": n,
            "steps": step,
            "periodic": periodic,
            "tail": tail,
            "period": period,
            "timed_out": timed_out,
            "recovered_unknown_match": None,
            "key_match": None,
            "works": None,
        }
        if periodic and predecessor is not None:
            candidate = key_from_state(predecessor, known_key_bytes, unknown_bits)
            candidate_unknown = key_from_state(predecessor, bytes(16), unknown_bits)
            actual_unknown = key_from_state(master, bytes(16), unknown_bits)
            entry["recovered_unknown_match"] = candidate_unknown == actual_unknown
            entry["key_match"] = candidate == master
            entry["works"] = AES.new(candidate, AES.MODE_ECB).encrypt(pt) == ct
        results.append(entry)

    periodic_rows = [r for r in results if r["periodic"]]
    quasi_rows = [r for r in results if r.get("tail") is not None]
    timed_out = sum(1 for r in results if r.get("timed_out"))
    return {
        "unknown_bits": n,
        "trials": trial_count,
        "max_steps": max_steps,
        "periodic_trials": len(periodic_rows),
        "quasi_periodic_trials": len(quasi_rows),
        "timed_out_trials": timed_out,
        "recovered_key_matches": sum(1 for r in periodic_rows if r.get("key_match")),
        "periodic_fraction": round(len(periodic_rows) / trial_count, 4) if trial_count else 0.0,
        "median_period": sorted(r["period"] for r in periodic_rows if r.get("period"))[len(periodic_rows) // 2]
        if periodic_rows else None,
        "expected_random_mapping_cycle_log2": round(n / 2.0, 3),
        "expected_random_mapping_cyclic_fraction_log2": round(-(n / 2.0) + 0.3258, 3),
        "results": results,
    }


def fast_power_leaf_calls(k: int) -> int:
    """Number of black-box F calls made by the squared-map tree for F^(2^k)(x).

    The 'squared map' trick only builds a larger function/code tree: evaluating
    it still calls F once per leaf, i.e. 2^k times.  This is the key complexity
    audit of the full-128-bit claim in arXiv:2608.22904.
    """
    calls = [0]

    def base(x: int) -> int:
        calls[0] += 1
        return x + 1

    def squared(fn: Callable[[int], int]) -> Callable[[int], int]:
        return lambda x: fn(fn(x))

    fn = base
    for _ in range(max(0, int(k))):
        fn = squared(fn)
    fn(0)
    return calls[0]


def full_key_cost_audit() -> Dict[str, Any]:
    """Transparent audit of extending local inversion to 128 unknown key bits."""
    return {
        "paper": "arXiv:2608.22904 (Sule & Telangi, 2026-08)",
        "claim": "partial recovery up to 80 unknown bits with 48 bits known; extrapolate to 128 unknown bits via 10-bit period search and fast powering",
        "partial_key_model_boundary": "64/72/80 unknown bits means the remaining 64/56/48 master-key bits are given/known; not a full AES attack",
        "full_128_expected_sequential_aes_calls_log2": 64.0,
        "full_128_expected_sequential_aes_calls": "~2^64 (random-mapping rho/cycle length; a random permutation would be ~2^127)",
        "full_128_cyclic_start_probability_log2": -63.674,
        "full_128_candidate_periods": 1024,
        "full_128_period_search_total_calls_log2_with_1024_candidates": 74.0,
        "fast_powering_is_not_black_box_shortcut": True,
        "fast_power_leaf_calls_2_pow_k": "2^k (k=64 -> 2^64 leaf AES calls)",
        "period_verification_cost": (
            "Evaluating F^(N)(x) for a black-box F via repeated squaring of the "
            "function code still performs N leaf calls, so checking 2^10 candidate "
            "periods near 2^64 costs ~2^74 sequential AES calls, not polynomial time."
        ),
        "quasi_periodic_gap": (
            "For a random map only a ~2^-64 fraction of starting points is cyclic; "
            "our small-scale trials are almost all quasi-periodic (tail > 0), for "
            "which the cycle predecessor is not a preimage and the claimed random-"
            "permutation repair is not established."
        ),
        "conclusion": (
            "Cycle finding can recover keys for small unknown-key-bit subsets "
            "with ~2^(n/2) black-box AES evaluations, but extending to n=128 "
            "still requires ~2^64 sequential AES evaluations for the cycle search "
            "(~2^74 across a 10-bit period window) and an unproven period-clustering "
            "guarantee; the claimed practical full AES-128 KPA break is not "
            "supported and is not implemented."
        ),
        "practical_black_box_10_round_break": False,
    }
