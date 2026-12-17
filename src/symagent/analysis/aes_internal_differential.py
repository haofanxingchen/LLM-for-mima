"""Cross-cipher transfer probes: internal differentials and rotational symmetry.

Internal differential cryptanalysis (Peyrin CRYPTO 2010 for ECHO/Grøstl;
Dinur-Dunkelman-Shamir FSE 2013 for Keccak; PAEQ/Dinamite) exploits a cipher
whose state is built from parallel identical components (e.g. Keccak's z-axis
periodicity or PAEQ's parallel AES branches).  A state with periodic internal
structure stays periodic through the round transformations until a non-periodic
round constant/key injection introduces an internal difference.

This module tests the AES analogue:

* AES's bytewise SubBytes and ShiftRows/MixColumns linear layer commute with
  cyclic column rotations (C4), so two column-periodic subspaces are invariant
  under the unkeyed AES round:
  - period 1 (all 4 columns identical): 32-dimensional (2^32 states),
  - period 2 (columns 0=2, 1=3): 64-dimensional (2^64 states).
* The AES-128 key schedule breaks both symmetries immediately after K0:
  sampling key-schedule-symmetric master keys gives symmetric round key counts
  only at round 0; Rcon and SubWord destroy column symmetry.  With standard keys,
  random plaintext-column symmetry is destroyed at the initial AddRoundKey, and
  internal-difference projection becomes full-weight immediately.
* Rotational cryptanalysis (ARX ciphers) is also audited: no nontrivial bit
  rotation of a byte commutes with the AES S-box (at most 2/256 matches) and no
  bit-rotation commutes with MixColumns.

These are negative method-transfer audits, not 10-round AES key recovery.
"""

from __future__ import annotations

import random
import time
from typing import Any, Dict, List, Sequence, Tuple

from ..ciphers import aes

SBOX = aes.SBOX


def _apply_perm(state: Sequence[int], perm: Sequence[int]) -> bytes:
    """Apply a byte permutation where perm[source] = destination index."""
    out = [0] * 16
    for src, dst in enumerate(perm):
        out[int(dst)] = int(state[src]) & 0xFF
    return bytes(out)


def _column_rotation_perm(k: int) -> List[int]:
    k = int(k) % 4
    perm = [0] * 16
    for c in range(4):
        for r in range(4):
            perm[4 * c + r] = 4 * ((c + k) % 4) + r
    return perm


def _row_rotation_perm(k: int) -> List[int]:
    k = int(k) % 4
    perm = [0] * 16
    for c in range(4):
        for r in range(4):
            perm[4 * c + r] = 4 * c + ((r + k) % 4)
    return perm


def _transpose_perm() -> List[int]:
    return [4 * r + c for c in range(4) for r in range(4)]


def _reverse_columns_perm() -> List[int]:
    return [4 * (3 - c) + r for c in range(4) for r in range(4)]


def _reverse_rows_perm() -> List[int]:
    return [4 * c + (3 - r) for c in range(4) for r in range(4)]


def _linear_layer(state: Sequence[int]) -> bytes:
    return bytes(aes.mix_columns(aes.shift_rows(list(state))))


def _commutes_with_linear_layer(perm: Sequence[int]) -> bool:
    # Exact check on all 128 GF(2) basis vectors of the AES state.
    for pos in range(16):
        for bit in range(8):
            state = [0] * 16
            state[pos] = 1 << bit
            left = _linear_layer(_apply_perm(state, perm))
            right = _apply_perm(_linear_layer(state), perm)
            if left != right:
                return False
    return True


def _cycle_count(perm: Sequence[int]) -> int:
    seen = [False] * len(perm)
    cycles = 0
    for start in range(len(perm)):
        if seen[start]:
            continue
        cycles += 1
        cur = start
        while not seen[cur]:
            seen[cur] = True
            cur = int(perm[cur])
    return cycles


def _fixed_dimension_bits(perm: Sequence[int]) -> int:
    # A state fixed by a byte permutation is constant on each cycle; each
    # cycle carries one free byte (8 bits).
    return 8 * _cycle_count(perm)


def _random_symmetric_state(rng: random.Random, perm: Sequence[int]) -> bytes:
    """Sample a state in the fixed subspace of a byte permutation."""
    cycles: List[List[int]] = []
    seen = [False] * 16
    for start in range(16):
        if seen[start]:
            continue
        cycle = []
        cur = start
        while not seen[cur]:
            seen[cur] = True
            cycle.append(cur)
            cur = int(perm[cur])
        cycles.append(cycle)
    state = [0] * 16
    for cycle in cycles:
        value = rng.randrange(256)
        for idx in cycle:
            state[idx] = value
    return bytes(state)


def _random_symmetric_key(rng: random.Random, perm: Sequence[int]) -> bytes:
    return _random_symmetric_state(rng, perm)


def _round_full(state: bytes, round_key: bytes) -> bytes:
    mixed = aes.mix_columns(aes.shift_rows(aes.sub_bytes(list(state))))
    return bytes(int(x) ^ int(y) for x, y in zip(mixed, round_key))


def _project_internal_difference_period2(state: Sequence[int]) -> bytes:
    """Internal difference between the two repeating column halves."""
    out: List[int] = []
    for r in range(4):
        out.append(int(state[4 * 0 + r]) ^ int(state[4 * 2 + r]))
    for r in range(4):
        out.append(int(state[4 * 1 + r]) ^ int(state[4 * 3 + r]))
    return bytes(out)


def _active_byte_count(data: bytes) -> int:
    return sum(1 for b in data if b != 0)


def _rotl8(value: int, rotation: int) -> int:
    value &= 0xFF
    rotation %= 8
    return ((value << rotation) | (value >> (8 - rotation))) & 0xFF


def internal_differential_probe(
    *, trials: int = 48, key_samples: int = 48, seed: int = 0,
) -> Dict[str, Any]:
    rng = random.Random(int(seed) ^ 0x1D1F5A)
    t0 = time.time()

    # 1. Natural byte-permutation symmetries of the AES linear layer.
    columns = {
        "colrot1": _column_rotation_perm(1),
        "colrot2": _column_rotation_perm(2),
        "colrot3": _column_rotation_perm(3),
    }
    others = {
        "rowrot1": _row_rotation_perm(1),
        "rowrot2": _row_rotation_perm(2),
        "rowrot3": _row_rotation_perm(3),
        "transpose": _transpose_perm(),
        "reverse_columns": _reverse_columns_perm(),
        "reverse_rows": _reverse_rows_perm(),
    }
    permutation_results: List[Dict[str, Any]] = []
    for name, perm in {**columns, **others}.items():
        commutes = _commutes_with_linear_layer(perm)
        permutation_results.append({
            "name": name,
            "commutes_with_linear_layer": bool(commutes),
            "cycle_count": _cycle_count(perm),
            "fixed_subspace_dimension_bits": _fixed_dimension_bits(perm),
        })
    commuting_names = [row["name"] for row in permutation_results
                       if row["commutes_with_linear_layer"]]
    noncommuting_names = [row["name"] for row in permutation_results
                          if not row["commutes_with_linear_layer"]]

    # 2. Column-periodic internal-symmetry subspaces.
    period1_perm = columns["colrot1"]
    period2_perm = columns["colrot2"]
    sample_state = bytes(rng.randrange(256) for _ in range(16))
    subbytes_commutes_any_perm = all(
        aes.sub_bytes(list(_apply_perm(sample_state, perm)))
        == list(_apply_perm(aes.sub_bytes(list(sample_state)), perm))
        for perm in (period1_perm, period2_perm)
    )
    internal_subspaces = [
        {
            "name": "column_period_1_all_columns_identical",
            "column_period": 1,
            "dimension_bits": _fixed_dimension_bits(period1_perm),
            "linear_layer_invariant": _commutes_with_linear_layer(period1_perm),
            "subbytes_invariant": bool(subbytes_commutes_any_perm),
        },
        {
            "name": "column_period_2_columns_0eq2_1eq3",
            "column_period": 2,
            "dimension_bits": _fixed_dimension_bits(period2_perm),
            "linear_layer_invariant": _commutes_with_linear_layer(period2_perm),
            "subbytes_invariant": bool(subbytes_commutes_any_perm),
        },
    ]

    # 3. Key-schedule symmetry break for symmetric master keys.
    ks_break: Dict[str, Any] = {
        "sampled_symmetric_master_keys": int(key_samples),
        "round_keys_symmetric_by_round": {},
    }
    for period, perm in (("period1", period1_perm), ("period2", period2_perm)):
        counts = [0] * 11
        for _ in range(int(key_samples)):
            key = _random_symmetric_key(rng, perm)
            round_keys = aes.expand_key(key, 10)
            for rnd, rk in enumerate(round_keys):
                if _apply_perm(rk, perm) == rk:
                    counts[rnd] += 1
        ks_break["round_keys_symmetric_by_round"][period] = counts
    ks_break["symmetric_round_keys_after_round0"] = bool(all(
        all(c == 0 for c in counts[1:])
        for counts in ks_break["round_keys_symmetric_by_round"].values()
    ))

    # 4. Standard-key symmetry survival and internal-difference activity.
    initial_symmetric = 0
    after_initial_ark_symmetric = 0
    after_round1_symmetric = 0
    after_round10_symmetric = 0
    internal_zero_after_initial = 0
    internal_zero_after_round1 = 0
    internal_zero_after_round10 = 0
    internal_activity_initial: List[int] = []
    internal_activity_round1: List[int] = []
    internal_activity_round10: List[int] = []
    round_key_symmetric_counts = [0] * 11
    for _ in range(int(trials)):
        key = bytes(rng.randrange(256) for _ in range(16))
        plaintext = _random_symmetric_state(rng, period2_perm)
        round_keys = aes.expand_key(key, 10)
        for rnd, rk in enumerate(round_keys):
            if _apply_perm(rk, period2_perm) == rk:
                round_key_symmetric_counts[rnd] += 1
        if _apply_perm(plaintext, period2_perm) == plaintext:
            initial_symmetric += 1
        state = bytes(int(x) ^ int(y) for x, y in zip(plaintext, round_keys[0]))
        if _apply_perm(state, period2_perm) == state:
            after_initial_ark_symmetric += 1
        proj = _project_internal_difference_period2(state)
        internal_activity_initial.append(_active_byte_count(proj))
        if not any(proj):
            internal_zero_after_initial += 1
        state_r1 = _round_full(state, round_keys[1])
        if _apply_perm(state_r1, period2_perm) == state_r1:
            after_round1_symmetric += 1
        proj1 = _project_internal_difference_period2(state_r1)
        internal_activity_round1.append(_active_byte_count(proj1))
        if not any(proj1):
            internal_zero_after_round1 += 1
        ciphertext = aes.encrypt_block(plaintext, key, 10)
        if _apply_perm(ciphertext, period2_perm) == ciphertext:
            after_round10_symmetric += 1
        proj10 = _project_internal_difference_period2(ciphertext)
        internal_activity_round10.append(_active_byte_count(proj10))
        if not any(proj10):
            internal_zero_after_round10 += 1

    def _avg(values: Sequence[int]) -> float:
        return round(sum(values) / len(values), 4) if values else 0.0

    standard_key_break = {
        "trials": int(trials),
        "initial_plaintext_symmetric_count": initial_symmetric,
        "after_initial_addroundkey_symmetric_count": after_initial_ark_symmetric,
        "after_round1_symmetric_count": after_round1_symmetric,
        "after_round10_ciphertext_symmetric_count": after_round10_symmetric,
        "round_keys_symmetric_by_round_period2": round_key_symmetric_counts,
        "internal_difference_zero_after_initial_ark_count": internal_zero_after_initial,
        "internal_difference_zero_after_round1_count": internal_zero_after_round1,
        "internal_difference_zero_after_round10_count": internal_zero_after_round10,
        "internal_difference_avg_active_bytes_initial_ark": _avg(internal_activity_initial),
        "internal_difference_avg_active_bytes_round1": _avg(internal_activity_round1),
        "internal_difference_avg_active_bytes_round10": _avg(internal_activity_round10),
        "random_baseline_avg_active_bytes_8": round(8.0 * 255.0 / 256.0, 4),
    }

    # 5. Symmetric-master-key weak-key trace: symmetry survives initial ARK and
    # unkeyed round-1 transform, but K1 is asymmetric and breaks it at round 1.
    weak_key = _random_symmetric_key(rng, period2_perm)
    weak_plaintext = _random_symmetric_state(rng, period2_perm)
    weak_round_keys = aes.expand_key(weak_key, 10)
    weak_state = bytes(int(x) ^ int(y) for x, y in zip(weak_plaintext, weak_round_keys[0]))
    weak_state_after_functions = bytes(
        aes.mix_columns(aes.shift_rows(aes.sub_bytes(list(weak_state))))
    )
    weak_state_after_round1 = _round_full(weak_state, weak_round_keys[1])
    weak_key_demo = {
        "symmetric_master_key_hex": weak_key.hex(),
        "symmetric_plaintext_hex": weak_plaintext.hex(),
        "round_key_0_symmetric": bool(_apply_perm(weak_round_keys[0], period2_perm) == weak_round_keys[0]),
        "round_key_1_symmetric": bool(_apply_perm(weak_round_keys[1], period2_perm) == weak_round_keys[1]),
        "state_symmetric_after_initial_ark": bool(_apply_perm(weak_state, period2_perm) == weak_state),
        "state_symmetric_after_round1_functions_before_k1": bool(
            _apply_perm(weak_state_after_functions, period2_perm) == weak_state_after_functions
        ),
        "state_symmetric_after_round1_addroundkey": bool(
            _apply_perm(weak_state_after_round1, period2_perm) == weak_state_after_round1
        ),
        "state_symmetric_after_full_10_rounds": bool(
            _apply_perm(aes.encrypt_block(weak_plaintext, weak_key, 10), period2_perm)
            == aes.encrypt_block(weak_plaintext, weak_key, 10)
        ),
    }

    # 6. Rotational cryptanalysis transfer audit (ARX-style symmetry).
    sbox_rotation_matches = {
        str(r): sum(1 for x in range(256)
                    if SBOX[_rotl8(x, r)] == _rotl8(SBOX[x], r))
        for r in range(1, 8)
    }
    mixcolumns_rotation_commuting: List[int] = []
    for r in range(1, 8):
        commutes = True
        for pos in range(16):
            for bit in range(8):
                state = [0] * 16
                state[pos] = 1 << bit
                rotated = [_rotl8(x, r) for x in state]
                left = [_rotl8(x, r) for x in aes.mix_columns(state)]
                right = aes.mix_columns(rotated)
                if left != right:
                    commutes = False
                    break
            if not commutes:
                break
        if commutes:
            mixcolumns_rotation_commuting.append(r)
    sbox_exact_symmetries = [
        int(r) for r, count in sbox_rotation_matches.items() if count == 256
    ]
    rotational = {
        "sbox_rotation_match_counts_out_of_256": sbox_rotation_matches,
        "sbox_exact_rotation_symmetries_r": sbox_exact_symmetries,
        "mixcolumns_bit_rotation_commuting_r": mixcolumns_rotation_commuting,
        "outcome": (
            "No nontrivial byte-bit rotation commutes with the AES S-box "
            "(match counts <=2/256) or MixColumns (no r=1..7 commutes); "
            "ARX rotational cryptanalysis does not transfer to AES."
        ),
    }

    verified = bool(
        "colrot1" in commuting_names
        and "colrot2" in commuting_names
        and "colrot3" in commuting_names
        and all(name in noncommuting_names for name in ("rowrot1", "transpose"))
        and all(int(row["dimension_bits"]) in (32, 64)
                and row["linear_layer_invariant"] is True
                and row["subbytes_invariant"] is True
                for row in internal_subspaces)
        and ks_break["symmetric_round_keys_after_round0"] is True
        and all(
            counts[0] == int(key_samples) and all(c == 0 for c in counts[1:])
            for counts in ks_break["round_keys_symmetric_by_round"].values()
        )
        and initial_symmetric == int(trials)
        and after_initial_ark_symmetric == 0
        and after_round1_symmetric == 0
        and after_round10_symmetric == 0
        and internal_zero_after_initial == 0
        and internal_zero_after_round1 == 0
        and internal_zero_after_round10 == 0
        and all(c == 0 for c in round_key_symmetric_counts[1:])
        and weak_key_demo["round_key_0_symmetric"] is True
        and weak_key_demo["round_key_1_symmetric"] is False
        and weak_key_demo["state_symmetric_after_initial_ark"] is True
        and weak_key_demo["state_symmetric_after_round1_functions_before_k1"] is True
        and weak_key_demo["state_symmetric_after_round1_addroundkey"] is False
        and weak_key_demo["state_symmetric_after_full_10_rounds"] is False
        and sbox_exact_symmetries == []
        and mixcolumns_rotation_commuting == []
    )

    return {
        "probe": "internal_differential_and_rotational_symmetry_transfer",
        "source_domain": (
            "internal differential cryptanalysis (ECHO/Grøstl, Keccak, PAEQ) "
            "and rotational cryptanalysis (ARX ciphers)"
        ),
        "commuting_byte_permutations": commuting_names,
        "noncommuting_natural_byte_permutations": noncommuting_names,
        "permutation_symmetry_table": permutation_results,
        "internal_symmetry_subspaces": internal_subspaces,
        "key_schedule_symmetry_break": ks_break,
        "standard_key_symmetry_break": standard_key_break,
        "weak_key_symmetry_demo": weak_key_demo,
        "rotational_cryptanalysis": rotational,
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Cross-cipher internal-differential and rotational-symmetry transfer "
            "audit. AES's linear layer commutes with column rotations (period-1 "
            "32-bit and period-2 64-bit symmetric subspaces), but the AES-128 key "
            "schedule breaks column symmetry immediately after K0 (Rcon/SubWord); "
            "with standard keys symmetry is destroyed at initial AddRoundKey and "
            "the internal-difference projection becomes full-weight immediately. "
            "No rotational bit-rotation symmetry exists in the AES S-box or "
            "MixColumns. These are structural negative results, not a 10-round "
            "black-box key recovery."
        ),
    }
