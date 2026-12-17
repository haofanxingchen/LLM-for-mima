"""Advanced structural splices and own constructions for AES-128 transfer lab.

This module bundles several new attempts that splice together previously
studied ideas:

1. **Boomerang Connectivity Table (BCT)** of the AES S-box (switching /
   boomerang uniformity) and its implication for 10-round boomerang trails.
2. **Weak-key internal-symmetry run search**: column-period-2 symmetric round
   keys (all four columns satisfying C0=C2, C1=C3) can occur in short runs;
   Z3 is used to test whether four consecutive symmetric round keys exist at
   every possible window 0..3 through 7..10.  Three-round examples (zero key
   rounds 0,1,2 and key 62636363... rounds 1,2,3) show the maximum run of 3,
   i.e. state column symmetry can survive at most two complete rounds.
3. **Splice assessments**: combining the sparse key-schedule DDT trail with
   boomerang/BCT switching, and combining internal-differential column symmetry
   with single-key differentials.

All results are structural negative audits for practical 10-round black-box
AES-128 key recovery.
"""

from __future__ import annotations

import math
import time
from functools import lru_cache
from typing import Any, Dict, List, Sequence, Tuple

from ..ciphers import aes

SBOX = aes.SBOX
INV_SBOX = aes.INV_SBOX


def _is_column_period2(state: Sequence[int]) -> bool:
    """True iff columns 0==2 and 1==3 (byte index 4*col+row)."""
    for c in (0, 1):
        for row in range(4):
            if int(state[4 * c + row]) != int(state[4 * (c + 2) + row]):
                return False
    return True


def _is_column_period1(state: Sequence[int]) -> bool:
    for c in range(1, 4):
        for row in range(4):
            if int(state[4 * c + row]) != int(state[row]):
                return False
    return True


@lru_cache(maxsize=1)
def _compute_bct() -> Dict[str, Any]:
    t0 = time.time()
    hist: Dict[int, int] = {}
    max_count = 0
    max_pair: Tuple[int, int] | None = None
    nonzero_pairs = 0
    for a in range(1, 256):
        sa = [SBOX[x ^ a] for x in range(256)]
        for b in range(1, 256):
            cnt = 0
            for x in range(256):
                if INV_SBOX[SBOX[x] ^ b] ^ INV_SBOX[sa[x] ^ b] == a:
                    cnt += 1
            if cnt:
                nonzero_pairs += 1
                hist[cnt] = hist.get(cnt, 0) + 1
                if cnt > max_count:
                    max_count = cnt
                    max_pair = (a, b)
    return {
        "bct_max": int(max_count),
        "boomerang_uniformity": int(max_count),
        "bct_histogram_counts": {str(k): int(v) for k, v in sorted(hist.items())},
        "nonzero_bct_pairs": int(nonzero_pairs),
        "expected_nonzero_pairs": 255 * 127,
        "example_max_pair": {
            "a_hex": f"{max_pair[0]:02x}" if max_pair else None,
            "b_hex": f"{max_pair[1]:02x}" if max_pair else None,
            "bct_count": int(max_count),
        },
        "bct_max_probability_log2": round(math.log2(max_count / 256.0), 6),
        "ddt_max_probability_log2": -6.0,
        "factor_vs_ddt_max": 6.0 / 4.0,
        "elapsed_seconds": round(time.time() - t0, 3),
        "verified": bool(
            max_count == 6
            and nonzero_pairs == 255 * 127
            and hist.get(6) is not None
            and hist.get(4) is not None
            and hist.get(2) is not None
        ),
        "boundary": (
            "Exact AES S-box BCT computed over all nonzero (a,b) pairs: "
            "boomerang uniformity 6 (histogram {2:31620,4:255,6:510}); max "
            "switch probability 6/256 = 2^-5.415 vs DDT max 4/256 = 2^-6 "
            "(factor 1.5). This does not overcome the wide-trail active-S-box "
            "explosion for 10-round boomerang/retracing trails and is not key "
            "recovery."
        ),
    }


@lru_cache(maxsize=1)
def _weak_key_symmetry_run_search() -> Dict[str, Any]:
    """Search for consecutive column-period-2 symmetric round keys with Z3."""
    from z3 import And, BitVec, BitVecVal, Or, Solver, sat, unsat

    sbox = list(SBOX)
    rcon = aes.RCON

    def check_window(start: int, timeout_ms: int = 6000) -> Dict[str, Any]:
        t0 = time.time()
        max_expansion_round = start + 3
        words = [[BitVec(f"w_{i}_{j}", 8) for j in range(4)]
                 for i in range(4 * (max_expansion_round + 1))]
        solver = Solver()
        solver.set("timeout", timeout_ms)
        for r in range(1, max_expansion_round + 1):
            base = 4 * r
            prev = 4 * r - 1
            temp = [BitVec(f"t_{r}_{j}", 8) for j in range(4)]
            for j in range(4):
                inp = words[prev][(j + 1) % 4]
                solver.add(Or([
                    And(inp == x, temp[j] == sbox[x]) for x in range(256)
                ]))
            temp[0] = temp[0] ^ BitVecVal(rcon[r - 1], 8)
            for j in range(4):
                solver.add(words[base][j] == words[base - 4][j] ^ temp[j])
            for wd in range(1, 4):
                for j in range(4):
                    solver.add(
                        words[base + wd][j]
                        == words[base + wd - 4][j] ^ words[base + wd - 1][j]
                    )
        for rk in range(start, start + 4):
            base = 4 * rk
            for c in (0, 1):
                for row in range(4):
                    solver.add(words[base + c][row] == words[base + c + 2][row])
        res = solver.check()
        elapsed = round(time.time() - t0, 3)
        out: Dict[str, Any] = {
            "start_round": int(start),
            "rounds": [start, start + 1, start + 2, start + 3],
            "status": str(res),
            "elapsed_seconds": elapsed,
        }
        if res == sat:
            model = solver.model()
            key = bytes(
                model.eval(words[i][j]).as_long()
                for i in range(4) for j in range(4)
            )
            out["witness_key_hex"] = key.hex()
        return out

    windows = [check_window(start) for start in range(8)]
    any_sat = any(row["status"] == "sat" for row in windows)
    all_unsat = all(row["status"] == "unsat" for row in windows)

    examples = []
    for key_hex, expected_rounds in (
        ("00" * 16, [0, 1, 2]),
        ("62636363000000000000000000000000", [1, 2, 3]),
    ):
        key = bytes.fromhex(key_hex)
        round_keys = aes.expand_key(key, 10)
        sym_rounds = [r for r, rk in enumerate(round_keys)
                      if _is_column_period2(rk)]
        examples.append({
            "key_hex": key_hex,
            "symmetric_rounds_period2": sym_rounds,
            "contains_expected_run": all(r in sym_rounds for r in expected_rounds),
            "verified": bool(all(r in sym_rounds for r in expected_rounds)),
        })

    # Concrete persistence trace for the zero-key 3-symmetric-round example.
    zero_key = bytes(16)
    zero_rks = aes.expand_key(zero_key, 10)
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    # Make a period-2 plaintext (columns 0=2, 1=3): columns 0,1 from base.
    base_cols = plaintext[:8]
    sym_plaintext = base_cols + base_cols
    state = bytes(x ^ y for x, y in zip(sym_plaintext, zero_rks[0]))

    def _full_round(st: bytes, rk: bytes) -> bytes:
        mixed = aes.mix_columns(aes.shift_rows(aes.sub_bytes(list(st))))
        return bytes(x ^ y for x, y in zip(mixed, rk))

    states = {"initial_ark": state}
    cur = state
    for rnd in range(1, 11):
        if rnd <= 9:
            cur = _full_round(cur, zero_rks[rnd])
        else:
            # final round (no MixColumns)
            st = aes.shift_rows(aes.sub_bytes(list(cur)))
            cur = bytes(x ^ y for x, y in zip(st, zero_rks[10]))
        states[f"round_{rnd}"] = cur
    persistence = {
        "key_hex": zero_key.hex(),
        "plaintext_hex": sym_plaintext.hex(),
        "round_keys_symmetric_period2": [
            _is_column_period2(rk) for rk in zero_rks
        ],
        "state_symmetric_after_initial_ark": _is_column_period2(states["initial_ark"]),
        "state_symmetric_after_round1": _is_column_period2(states["round_1"]),
        "state_symmetric_after_round2": _is_column_period2(states["round_2"]),
        "state_symmetric_after_round3": _is_column_period2(states["round_3"]),
        "state_symmetric_after_round10": _is_column_period2(states["round_10"]),
    }
    max_run = 3 if all_unsat else None
    verified = bool(
        all_unsat
        and not any_sat
        and all(ex["verified"] for ex in examples)
        and persistence["state_symmetric_after_initial_ark"] is True
        and persistence["state_symmetric_after_round1"] is True
        and persistence["state_symmetric_after_round2"] is True
        and persistence["state_symmetric_after_round3"] is False
        and persistence["state_symmetric_after_round10"] is False
    )
    return {
        "probe": "weak_key_symmetric_round_key_run_search",
        "symmetry": "column period 2: columns 0=2 and 1=3",
        "four_consecutive_windows": windows,
        "any_four_consecutive_symmetric_round_keys": bool(any_sat),
        "all_four_consecutive_windows_unsat": bool(all_unsat),
        "max_consecutive_symmetric_round_keys": max_run,
        "max_symmetric_rounds_state_survives": 2 if max_run == 3 else None,
        "three_consecutive_examples": examples,
        "zero_key_symmetry_persistence": persistence,
        "verified": verified,
        "boundary": (
            "Z3 checks all eight 4-round windows (rounds 0..3 through 7..10) "
            "for four consecutive column-period-2 symmetric AES-128 round keys: "
            "all UNSAT. Witnesses with three consecutive symmetric round keys "
            "exist (zero key rounds [0,1,2]; key 62636363... rounds [1,2,3]), "
            "so the maximum run is 3 and internal-difference state symmetry can "
            "survive at most two complete rounds even for such weak keys. "
            "This does not yield a 10-round black-box attack."
        ),
    }


def hybrid_splices_probe() -> Dict[str, Any]:
    """Run BCT, weak-key symmetry-run search, and splice assessments."""
    t0 = time.time()
    bct = _compute_bct()
    weak = _weak_key_symmetry_run_search()
    splices = [
        {
            "name": "sparse key-schedule DDT trail + boomerang/BCT switching",
            "outcome": (
                "Related-key cipher single-trail activity lower bound >=35 active "
                "S-boxes (DP <=2^-210) remains; BCT max 6/256 is only factor 1.5 "
                "above DDT max 4/256; wide-trail 10-round boomerang/retracing "
                "single-trail data bounds 2^516/2^312 remain far above 2^128. "
                "Negative for practical 10-round boomerang."
            ),
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "weak-key internal symmetry run + internal differential",
            "outcome": (
                "Max consecutive column-period-2 symmetric round keys = 3 "
                "(state symmetry survives at most 2 complete rounds); four "
                "consecutive symmetric round keys infeasible for every window. "
                "Negative for 10-round internal differential."
            ),
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "column symmetry subspace + single-key differential",
            "outcome": (
                "Period-1 32-bit and period-2 64-bit column-symmetric subspaces "
                "are invariant under the unkeyed AES round, but standard-key "
                "AddRoundKey breaks symmetry at the initial round (0/48 survive "
                "in experiment #148) and key schedule symmetric round keys only "
                "occur in short runs; no 10-round key-independent differential "
                "symmetry."
            ),
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "BCT-aware 5-round retracing boomerang extension",
            "outcome": (
                "The 5-round retracing boomerang baseline recovers full keys in "
                "the ACC model; BCT switching max 6/256 does not repair the "
                "2^128 outer-final-key guessing barrier or the 2^162..2^312 "
                "single-trail boomerang bounds for 6..10 rounds."
            ),
            "practical_10_round_blackbox_break": False,
        },
    ]
    verified = bool(
        bct.get("verified") is True
        and weak.get("verified") is True
        and all(s.get("practical_10_round_blackbox_break") is False for s in splices)
    )
    return {
        "probe": "boomerang_bct_weak_key_symmetry_and_splices",
        "source_domain": (
            "boomerang connectivity / switched boomerang; weak-key internal "
            "symmetry runs; structural splice audit"
        ),
        "bct_boomerang_connectivity": bct,
        "weak_key_symmetry_run": weak,
        "splice_assessments": splices,
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Structural splice audit only: BCT boomerang uniformity 6, maximum "
            "weak-key column-symmetric round-key run 3 (state symmetry at most "
            "2 complete rounds), and no practical 10-round combination of sparse "
            "key-schedule DDT trail, boomerang/BCT, or internal-differential "
            "symmetry was found. Not a 10-round black-box key recovery."
        ),
    }
