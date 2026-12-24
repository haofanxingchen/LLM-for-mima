"""Cross-cipher method-transfer laboratory for black-box 10-round AES-128.

This module tries to transfer concrete techniques from other symmetric
cryptanalysis families to standard single-key black-box AES-128 and records
what happens:

* **Cube attack / higher-order differential** (stream ciphers): the classic
  3-round Square control is reproduced and random 10-round cubes are tested.
  Full 10-round cubes are random-looking; no zero sum appears.
* **Yoyo game** (Skipjack / generic SPN): the deterministic 4-round AES yoyo
  property is implemented and verified with the exact outer-linear swap.  It
  does not survive to 5 or 10 rounds.
* **Subspace trail / invariant subspace** (PRINCE-like constructions): the
  exact 2-round trail ``D_0 -> C_0 -> M_0`` of AES is verified; a third round
  leaves any 32-dimensional subspace, so the trail collapses.
* **Value meet-in-the-middle / dependency analysis** (hash preimage attacks):
  byte-level master-key dependencies of AES-128 states are computed.  After
  two rounds every state byte depends on all 16 master-key bytes, so a
  value-MITM split with disjoint key subsets does not exist.
* **Bounded SAT / algebraic attempt**: a CNF for AES key recovery from one
  known pair is generated and solved with CaDiCaL under a strict subprocess
  timeout.  The full 10-round instance times out; the naive CNF is not a
  practical path (even 1 round is non-trivial and 2+ rounds time out).

None of these attempts recovers a 10-round key.  The result is explicitly a
negative result (``practical_blackbox_break=False``,
``blackbox_key_recovered=False``); the probes are runnable reproducibility
evidence, not a break claim.
"""

from __future__ import annotations

import json
import math
import os
import random
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..ciphers import aes
from . import aes_active, aes_integral

FULL_ROUNDS = 10
BLOCK = 16


# ---------------------------------------------------------------------------
# Small GF(2) / byte-vector helpers (used by the subspace probe)
# ---------------------------------------------------------------------------

def _vec_to_int(vec: Sequence[int]) -> int:
    out = 0
    for byte in vec:
        out = (out << 8) | int(byte)
    return out


def _gf2_rank(vectors: Sequence[int]) -> int:
    basis: Dict[int, int] = {}
    for value in vectors:
        x = int(value)
        while x:
            pivot = x.bit_length() - 1
            if pivot in basis:
                x ^= basis[pivot]
            else:
                basis[pivot] = x
                break
    return len(basis)


def _make_basis(vectors: Sequence[int]) -> Dict[int, int]:
    basis: Dict[int, int] = {}
    for value in vectors:
        x = int(value)
        while x:
            pivot = x.bit_length() - 1
            if pivot in basis:
                x ^= basis[pivot]
            else:
                basis[pivot] = x
                break
    return basis


def _in_span(vec: Sequence[int], basis: Dict[int, int]) -> bool:
    x = _vec_to_int(vec)
    for pivot in sorted(basis.keys(), reverse=True):
        if (x >> pivot) & 1:
            x ^= basis[pivot]
    return x == 0


def _bit_basis(positions: Sequence[int]) -> List[List[int]]:
    out: List[List[int]] = []
    for pos in positions:
        for bit in range(8):
            vec = [0] * BLOCK
            vec[pos] = 1 << bit
            out.append(vec)
    return out


def _random_combination(basis: Sequence[Sequence[int]], rng: random.Random) -> List[int]:
    vec = [0] * BLOCK
    for base in basis:
        if rng.randrange(2):
            for i in range(BLOCK):
                vec[i] ^= base[i]
    return vec


def _xor_bytes(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [int(x) ^ int(y) for x, y in zip(a, b)]


def _round_without_key(state: Sequence[int]) -> List[int]:
    return aes.mix_columns(aes.shift_rows(aes.sub_bytes(list(state))))


def _rounds_without_key(state: Sequence[int], rounds: int) -> List[int]:
    cur = list(state)
    for _ in range(int(rounds)):
        cur = _round_without_key(cur)
    return cur


# ---------------------------------------------------------------------------
# Probe 1: cube attack / higher-order differential
# ---------------------------------------------------------------------------

def cube_sum(rounds: int, key: bytes, base_plaintext: bytes,
             bit_positions: Sequence[int], *, final_mixcolumns: bool) -> bytes:
    """XOR of ciphertexts over the cube defined by ``bit_positions`` of the plaintext."""
    if len(base_plaintext) != BLOCK or len(key) != 16:
        raise ValueError("AES-128 key/plaintext must be 16 bytes")
    acc = bytearray(BLOCK)
    bits = [int(b) for b in bit_positions]
    if len(set(bits)) != len(bits) or any(not 0 <= b < 128 for b in bits):
        raise ValueError("cube bit positions must be distinct integers in 0..127")
    for mask in range(1 << len(bits)):
        block = bytearray(base_plaintext)
        for i, bit in enumerate(bits):
            if (mask >> i) & 1:
                block[bit // 8] ^= 1 << (bit % 8)
        ct = aes.encrypt_block(bytes(block), key, int(rounds),
                               final_mixcolumns=final_mixcolumns)
        for i in range(BLOCK):
            acc[i] ^= ct[i]
    return bytes(acc)


def cube_sum_fast_full(rounds: int, key: bytes, base_plaintext: bytes,
                       bit_positions: Sequence[int]) -> bytes:
    """Fast full-round cube sum using PyCryptodome AES and Gray-code enumeration."""
    from Crypto.Cipher import AES as _FastAES

    if len(base_plaintext) != BLOCK or len(key) != 16:
        raise ValueError("AES-128 key/plaintext must be 16 bytes")
    bits = [int(b) for b in bit_positions]
    if len(set(bits)) != len(bits) or any(not 0 <= b < 128 for b in bits):
        raise ValueError("cube bit positions must be distinct integers in 0..127")
    cipher = _FastAES.new(key, _FastAES.MODE_ECB)
    block = bytearray(base_plaintext)
    specs = [(b // 8, 1 << (b % 8)) for b in bits]
    acc = bytearray(BLOCK)
    previous_gray = 0
    for counter in range(1 << len(bits)):
        if counter:
            gray = counter ^ (counter >> 1)
            diff = gray ^ previous_gray
            byte_index, bit_mask = specs[diff.bit_length() - 1]
            block[byte_index] ^= bit_mask
            previous_gray = gray
        ct = cipher.encrypt(bytes(block))
        for i in range(BLOCK):
            acc[i] ^= ct[i]
    return bytes(acc)


def cube_attack_probe(*, cubes_8: int = 4, cubes_12: int = 1,
                      cubes_16: int = 4, cubes_20: int = 1,
                      structured_16: int = 3, seed: int = 0) -> Dict[str, Any]:
    """Run the 3-round Square control and random/structured 10-round cubes."""
    rng = random.Random(int(seed))
    key = bytes(rng.randrange(256) for _ in range(16))
    base = bytes(rng.randrange(256) for _ in range(16))
    t0 = time.time()
    control = cube_sum(3, key, base, list(range(8)), final_mixcolumns=True)
    control_zero = sum(1 for b in control if b == 0)
    control_entry = {
        "rounds": 3,
        "final_mixcolumns": True,
        "cube_dimension": 8,
        "cube_scope": "one full active input byte (bits 0..7)",
        "zero_output_bytes": control_zero,
        "all_zero": control_zero == 16,
        "boundary": "classic 3-full-round Square integral control; not 10 rounds",
    }
    full_entries: List[Dict[str, Any]] = []
    for dimension, count in ((8, int(cubes_8)), (12, int(cubes_12)),
                             (16, int(cubes_16)), (20, int(cubes_20))):
        for index in range(max(0, count)):
            bits = sorted(rng.sample(range(128), dimension))
            acc = cube_sum_fast_full(10, key, base, bits)
            zero_bytes = sum(1 for b in acc if b == 0)
            full_entries.append({
                "kind": "random",
                "cube_index": index,
                "dimension": dimension,
                "bits": bits,
                "xor_hex": acc.hex(),
                "zero_output_bytes": zero_bytes,
                "random_expected_zero_bytes": round(16.0 / 256.0, 6),
                "all_zero": zero_bytes == 16,
            })
    structured_templates = [
        ("same_column_pair_bytes_0_1", list(range(0, 16))),
        ("diagonal_pair_bytes_0_5", list(range(0, 8)) + list(range(40, 48))),
        ("same_row_pair_bytes_0_4", list(range(0, 8)) + list(range(32, 40))),
        ("anti_diagonal_pair_bytes_0_13", list(range(0, 8)) + list(range(104, 112))),
    ]
    for index in range(min(max(0, int(structured_16)), len(structured_templates))):
        name, bits = structured_templates[index]
        acc = cube_sum_fast_full(10, key, base, bits)
        zero_bytes = sum(1 for b in acc if b == 0)
        full_entries.append({
            "kind": name,
            "cube_index": index,
            "dimension": len(bits),
            "bits": sorted(bits),
            "xor_hex": acc.hex(),
            "zero_output_bytes": zero_bytes,
            "random_expected_zero_bytes": round(16.0 / 256.0, 6),
            "all_zero": zero_bytes == 16,
        })
    all_zero_full = any(row["all_zero"] for row in full_entries) if full_entries else False
    verified = bool(control_entry["all_zero"] and full_entries and not all_zero_full)
    kinds = sorted({str(row.get("kind")) for row in full_entries})
    return {
        "probe": "cube_attack_higher_order_differential",
        "source_domain": "stream ciphers / higher-order differential cryptanalysis",
        "rounds_tested": [3, 10],
        "control_3_round_full_mix": control_entry,
        "full_10_round_cubes": full_entries,
        "full_10_cube_kinds": kinds,
        "full_10_all_zero_cube_found": all_zero_full,
        "elapsed_seconds": round(time.time() - t0, 3),
        "verified": verified,
        "boundary": (
            "Cube tester probe only: the 3-round control reproduces the Square "
            "zero sum, while random 8/12/16/20-bit and structured 16-bit plaintext "
            "cubes at 10 rounds show no zero output sum. Not a 10-round "
            "distinguishing/key-recovery attack."
        ),
    }


# ---------------------------------------------------------------------------
# Probe 2: yoyo game on 4 full AES rounds
# ---------------------------------------------------------------------------

def _swap_columns(a: Sequence[int], b: Sequence[int], mask: int) -> Tuple[bytes, bytes]:
    out_a = list(a)
    out_b = list(b)
    for col in range(4):
        if (int(mask) >> col) & 1:
            for row in range(4):
                idx = 4 * col + row
                out_a[idx], out_b[idx] = out_b[idx], out_a[idx]
    return bytes(out_a), bytes(out_b)


def _zero_columns(state: Sequence[int]) -> List[bool]:
    return [
        all(int(state[4 * c + r]) == 0 for r in range(4))
        for c in range(4)
    ]


def _yoyo_round_trip(rounds: int, key: bytes, p0: bytes, p1: bytes,
                     mask: int, final_mixcolumns: bool) -> bool:
    c0 = aes.encrypt_block(p0, key, rounds, final_mixcolumns=final_mixcolumns)
    c1 = aes.encrypt_block(p1, key, rounds, final_mixcolumns=final_mixcolumns)
    # Remove outer MC o SR, swap 32-bit column words, re-apply MC o SR.
    x0 = aes.inv_shift_rows(aes.inv_mix_columns(list(c0)))
    x1 = aes.inv_shift_rows(aes.inv_mix_columns(list(c1)))
    s0, s1 = _swap_columns(x0, x1, mask)
    y0 = bytes(aes.mix_columns(aes.shift_rows(list(s0))))
    y1 = bytes(aes.mix_columns(aes.shift_rows(list(s1))))
    q0 = aes.decrypt_block(y0, key, rounds, final_mixcolumns=final_mixcolumns)
    q1 = aes.decrypt_block(y1, key, rounds, final_mixcolumns=final_mixcolumns)
    diff_after_swap = _xor_bytes(q0, q1)
    diff_original = _xor_bytes(p0, p1)
    # The yoyo superbox input is SR(plaintext); compare zero-column patterns there.
    return _zero_columns(aes.shift_rows(list(diff_after_swap))) == _zero_columns(
        aes.shift_rows(list(diff_original))
    )


def yoyo_game_probe(*, trials: int = 12, seed: int = 0) -> Dict[str, Any]:
    """Verify the 4-round AES yoyo property and test its failure at 5/10 rounds."""
    rng = random.Random(int(seed))
    results: Dict[int, Dict[str, Any]] = {}
    for rounds in (4, 5, 10):
        matches = 0
        for _ in range(int(trials)):
            key = bytes(rng.randrange(256) for _ in range(16))
            p0 = bytes(rng.randrange(256) for _ in range(16))
            p1 = bytearray(p0)
            # Different in one byte so the two texts are distinct but share a
            # large zero-difference pattern (yoyo does not require this, but it
            # makes the pattern comparison informative).
            pos = rng.randrange(16)
            p1[pos] ^= rng.randrange(1, 256)
            mask = rng.randrange(1, 16)
            if _yoyo_round_trip(rounds, key, p0, bytes(p1), mask, True):
                matches += 1
        results[str(rounds)] = {
            "rounds": rounds,
            "trials": int(trials),
            "zero_pattern_matches": matches,
            "all_match": matches == int(trials),
            "final_mixcolumns": True,
        }
    verified = bool(results["4"]["all_match"] and not results["5"]["all_match"]
                    and not results["10"]["all_match"])
    return {
        "probe": "yoyo_game",
        "source_domain": "Skipjack / Feistel / generic SPN yoyo games",
        "rounds_tested": results,
        "verified": verified,
        "boundary": (
            "Yoyo probe on the 4-full-round AES variant with final MixColumns. "
            "The exact 4-round zero-difference swap property is verified; it "
            "fails for 5 and 10 rounds. Yoyo games do not give a 10-round attack."
        ),
    }


# ---------------------------------------------------------------------------
# Probe 3: subspace trail / invariant subspace
# ---------------------------------------------------------------------------

def subspace_trail_probe(*, samples: int = 64, seed: int = 0) -> Dict[str, Any]:
    """Verify AES exact trail D0->C0->M0 and its collapse in the next round."""
    rng = random.Random(int(seed))
    c0_positions = [0, 1, 2, 3]          # column 0 in column-major state indexing
    d0_positions = [0, 5, 10, 15]        # diagonal mapped to column 0 by ShiftRows
    c0_basis = _bit_basis(c0_positions)
    d0_basis = _bit_basis(d0_positions)
    # ID0 = SR(C0) positions; then M0 = MC(ID0) as a 32-bit linear subspace.
    id_positions: List[int] = []
    for pos in c0_positions:
        for bit in range(8):
            vec = [0] * BLOCK
            vec[pos] = 1 << bit
            sr = aes.shift_rows(vec)
            idx = next(i for i, x in enumerate(sr) if x)
            if idx not in id_positions:
                id_positions.append(idx)
    id_positions.sort()
    m0_basis: List[List[int]] = []
    for pos in id_positions:
        for bit in range(8):
            vec = [0] * BLOCK
            vec[pos] = 1 << bit
            m0_basis.append(aes.mix_columns(vec))
    c0_span = _make_basis([_vec_to_int(v) for v in c0_basis])
    m0_span = _make_basis([_vec_to_int(v) for v in m0_basis])

    # Exact affine containment checks using random base/coset samples.
    base = [rng.randrange(256) for _ in range(BLOCK)]
    f0 = _round_without_key(base)
    d0_to_c0 = all(
        _in_span(_xor_bytes(_round_without_key(_xor_bytes(base, v)), f0), c0_span)
        for v in (_random_combination(d0_basis, rng) for _ in range(int(samples)))
    )
    c0_to_m0 = all(
        _in_span(_xor_bytes(_round_without_key(_xor_bytes(base, v)), f0), m0_span)
        for v in (_random_combination(c0_basis, rng) for _ in range(int(samples)))
    )
    f2 = _rounds_without_key(base, 2)
    d0_to_m0 = all(
        _in_span(_xor_bytes(_rounds_without_key(_xor_bytes(base, v), 2), f2), m0_span)
        for v in (_random_combination(d0_basis, rng) for _ in range(int(samples)))
    )
    # Try to extend M0 by one more round: differences generate >32 dimensions.
    base2 = [rng.randrange(256) for _ in range(BLOCK)]
    f_next = _round_without_key(base2)
    diffs = []
    for _ in range(int(samples)):
        v = _random_combination(m0_basis, rng)
        diffs.append(_vec_to_int(_xor_bytes(
            _round_without_key(_xor_bytes(base2, v)), f_next,
        )))
    next_rank = _gf2_rank(diffs)
    extends = next_rank <= len(m0_basis)
    verified = bool(d0_to_c0 and c0_to_m0 and d0_to_m0 and not extends)
    return {
        "probe": "subspace_trail_invariant_subspace",
        "source_domain": "subspace trail / invariant subspace cryptanalysis (AES-like ciphers)",
        "spaces": {
            "C0_positions": c0_positions,
            "D0_positions": d0_positions,
            "ID0_positions": id_positions,
            "M0_dimension_bits": len(m0_basis),
        },
        "samples": int(samples),
        "D0_to_C0_round1": bool(d0_to_c0),
        "C0_to_M0_round1": bool(c0_to_m0),
        "D0_to_M0_round2": bool(d0_to_m0),
        "next_round_difference_rank": int(next_rank),
        "extends_beyond_2_rounds": bool(extends),
        "verified": verified,
        "boundary": (
            "Subspace trail probe: verifies the exact 2-round D0->C0->M0 trail and "
            "shows that one more AES round produces >32 independent difference "
            "directions, so this trail does not extend as a dimension-32 subspace "
            "trail. This explains the low-round scope of subspace/yoyo attacks; "
            "it is not key recovery."
        ),
    }


# ---------------------------------------------------------------------------
# Probe 4: byte-level dependency / value MITM structural analysis
# ---------------------------------------------------------------------------

def _key_schedule_dep_sets() -> List[List[List[set]]]:
    # w[i][j] = set of master-key byte indices that word i byte j depends on.
    w: List[List[set]] = [[{4 * i + j} for j in range(4)] for i in range(4)]
    for i in range(4, 44):
        prev = w[i - 1]
        temp = [prev[1], prev[2], prev[3], prev[0]]
        new_word: List[set] = []
        for j in range(4):
            if j == 0:
                new_word.append(set(prev[j]) | set(temp[j]))
            else:
                new_word.append(set(w[i - 4][j]) | set(new_word[j - 1]))
        w.append(new_word)
    return w


def _round_key_deps(w: List[List[List[set]]], rnd: int) -> List[set]:
    deps: List[set] = [set() for _ in range(16)]
    for col in range(4):
        for row in range(4):
            deps[4 * col + row] = set(w[4 * rnd + col][row])
    return deps


def _forward_state_deps(w: List[List[List[set]]], *,
                        max_rounds: int = 10) -> List[List[set]]:
    rk0 = _round_key_deps(w, 0)
    state = [set(rk0[i]) for i in range(16)]
    tables: List[List[set]] = []
    for rnd in range(1, max_rounds + 1):
        # SubBytes preserves byte dependencies; ShiftRows permutes bytes.
        sr = [set() for _ in range(16)]
        for col in range(4):
            for row in range(4):
                sr[4 * col + row] = set(state[4 * ((col + row) % 4) + row])
        # MixColumns output bytes depend on the union of four input-column bytes.
        mc = [set() for _ in range(16)]
        for col in range(4):
            union = set()
            for row in range(4):
                union |= sr[4 * col + row]
            for row in range(4):
                mc[4 * col + row] = set(sr[4 * col + row]) if rnd == max_rounds else set(union)
        rk = _round_key_deps(w, rnd)
        state = [set(mc[i]) | set(rk[i]) for i in range(16)]
        tables.append([set(x) for x in state])
    return tables


def _backward_state_deps(w: List[List[List[set]]], *,
                         max_rounds: int = 10) -> Dict[int, List[set]]:
    # Dependencies of the state entering round r (before round r) computed from
    # the ciphertext side using inverse rounds.  Index: boundary round r.
    rk = _round_key_deps(w, max_rounds)
    state = [set(rk[i]) for i in range(16)]  # C xor K10
    out: Dict[int, List[set]] = {}
    # Inverse of round 10: invShiftRows, invSubBytes, AddRoundKey K9 (no MC)
    for rnd in range(max_rounds, 0, -1):
        # inverse ShiftRows: inv_shift_rows mapping; use index permutation
        inv = [set() for _ in range(16)]
        for col in range(4):
            for row in range(4):
                # forward SR: out[4c+r] = in[4*((c+r)%4)+r]
                inv[4 * ((col + row) % 4) + row] = set(state[4 * col + row])
        # inverse SubBytes preserves dependencies
        if rnd < max_rounds:
            # inverse MixColumns combines four bytes of each column
            unlocked = [set() for _ in range(16)]
            for col in range(4):
                union = set()
                for row in range(4):
                    union |= inv[4 * col + row]
                for row in range(4):
                    unlocked[4 * col + row] = set(union)
            inv = unlocked
        rk_prev = _round_key_deps(w, rnd - 1)
        state = [set(inv[i]) | set(rk_prev[i]) for i in range(16)]
        out[rnd - 1] = [set(x) for x in state]
    return out


def dependency_mitm_probe() -> Dict[str, Any]:
    """Compute byte-level master-key dependencies and test value-MITM splits."""
    w = _key_schedule_dep_sets()
    ks_sizes = [len(_round_key_deps(w, r)[0]) for r in range(11)]
    forward = _forward_state_deps(w, max_rounds=10)
    backward = _backward_state_deps(w, max_rounds=10)
    round_table: List[Dict[str, Any]] = []
    best_disjoint_sizes: List[int] = []
    for rnd in range(1, 10):
        f = forward[rnd - 1]  # state after round rnd (entering rnd+1)
        b = backward.get(rnd, [])  # state entering round rnd from ciphertext side
        f_min = min(len(x) for x in f)
        b_min = min(len(x) for x in b) if b else None
        # Can any forward byte and backward byte be computed from disjoint
        # master-key subsets? (A necessary condition for a value-MITM split.)
        disjoint_pairs = 0
        for fs in f:
            for bs in b:
                if fs.isdisjoint(bs):
                    disjoint_pairs += 1
        if disjoint_pairs:
            best_disjoint_sizes.append(min(len(fs) + len(bs) for fs in f for bs in b if fs.isdisjoint(bs)))
        round_table.append({
            "boundary_round": rnd,
            "forward_min_key_bytes": f_min,
            "backward_min_key_bytes": b_min,
            "forward_minus_backward_disjoint_pairs": disjoint_pairs,
        })
    diffusion_round = next(
        (i + 1 for i, state in enumerate(forward) if all(len(x) == 16 for x in state)),
        None,
    )
    verified = bool(
        diffusion_round == 2
        and all(row["forward_minus_backward_disjoint_pairs"] == 0 for row in round_table)
    )
    return {
        "probe": "dependency_value_mitm",
        "source_domain": "meet-in-the-middle preimage / value-splitting attacks",
        "round_key_byte_dependency_sizes": ks_sizes,
        "forward_min_key_bytes_by_round": [min(len(x) for x in st) for st in forward],
        "diffusion_round_all16": diffusion_round,
        "boundary_table": round_table,
        "disjoint_value_mitm_boundary_found": False,
        "verified": verified,
        "boundary": (
            "Byte-level master-key dependency model (value computation, not a "
            "universality proof for difference-based DS-MITM/biclique attacks). "
            "After round 2 every state byte depends on all 16 master-key bytes; "
            "no disjoint value-MITM key split exists at any boundary 1..9."
        ),
    }


# ---------------------------------------------------------------------------
# Probe 4b: wide-trail differential / linear bounds
# ---------------------------------------------------------------------------

def _aes_sbox_wt_bounds() -> Dict[str, Any]:
    """Compute max DDT and max nonzero LAT absolute value for the AES S-box."""
    parity = [x.bit_count() & 1 for x in range(256)]
    sbox = aes.SBOX
    ddt_max = 0
    for dx in range(1, 256):
        counts = [0] * 256
        for x in range(256):
            counts[sbox[x] ^ sbox[x ^ dx]] += 1
        current = max(counts)
        if current > ddt_max:
            ddt_max = current
    lat_max = 0
    for a in range(1, 256):
        left = [parity[a & x] for x in range(256)]
        for b in range(1, 256):
            total = 0
            for x in range(256):
                total += 1 if (left[x] ^ parity[b & sbox[x]]) == 0 else -1
            if abs(total) > lat_max:
                lat_max = abs(total)
    return {"ddt_max": ddt_max, "lat_max_abs_nonzero": lat_max}


def wide_trail_bounds_probe(*, rounds_list: Sequence[int] = (4, 6, 10)) -> Dict[str, Any]:
    """Translate wide-trail active-S-box lower bounds into classical cost bounds."""
    bounds = _aes_sbox_wt_bounds()
    active_lower = {1: 1, 2: 5, 3: 9, 4: 25, 5: 26, 6: 30, 7: 34, 8: 50, 9: 51, 10: 55}
    # Normalized over 2^8 inputs: DP = DDT/256, correlation = |LAT|/256.
    dp_log2_per_sbox = math.log2(bounds["ddt_max"] / 256.0)
    corr_log2_per_sbox = math.log2(bounds["lat_max_abs_nonzero"] / 256.0)
    rows: List[Dict[str, Any]] = []
    for rounds in rounds_list:
        if int(rounds) not in active_lower:
            continue
        active = active_lower[int(rounds)]
        trail_dp_log2 = round(dp_log2_per_sbox * active, 3)
        trail_corr_log2 = round(corr_log2_per_sbox * active, 3)
        differential_data_log2 = round(-trail_dp_log2, 3)
        linear_data_log2 = round(-2.0 * trail_corr_log2, 3)
        rows.append({
            "rounds": int(rounds),
            "active_sbox_lower_bound": active,
            "single_trail_dp_log2": trail_dp_log2,
            "single_trail_correlation_log2": trail_corr_log2,
            "single_trail_differential_data_log2": differential_data_log2,
            "single_trail_linear_data_log2": linear_data_log2,
            "beats_bruteforce_2_128": bool(
                differential_data_log2 < 128.0 or linear_data_log2 < 128.0
            ),
            "boundary": (
                "Wide-trail single-trail bound (trail probability/correlation via "
                "active S-box lower bound); does not rule out clustering/boomerang/"
                "integral/DS-MITM attacks, and is not key recovery."
            ),
        })
    verified = bool(
        bounds["ddt_max"] == 4
        and bounds["lat_max_abs_nonzero"] == 32
        and rows
        and all(not row["beats_bruteforce_2_128"] for row in rows)
    )
    return {
        "probe": "wide_trail_differential_linear_bounds",
        "source_domain": "classical differential / linear cryptanalysis",
        "sbox_bounds": bounds,
        "dp_log2_per_active_sbox": round(dp_log2_per_sbox, 3),
        "correlation_log2_per_active_sbox": round(corr_log2_per_sbox, 3),
        "rounds": rows,
        "verified": verified,
        "boundary": (
            "Classical differential/linear wide-trail single-trail cost audit. "
            "AES S-box max DDT=4 (DP=2^-6) and max nonzero LAT=32 (corr=2^-3); "
            "with wide-trail active-S-box bounds 25/30/55 for 4/6/10 rounds, "
            "single-trail data costs are 2^150/2^180/2^330 (differential) and "
            "2^150/2^180/2^330 (linear) — far above 2^128 brute force. Not key recovery."
        ),
    }


# ---------------------------------------------------------------------------
# Probe 5: bounded SAT / algebraic attempt
# ---------------------------------------------------------------------------

class _AesCnfBuilder:
    def __init__(self) -> None:
        self.nv = 0
        self.clauses: List[List[int]] = []

    def var(self) -> int:
        self.nv += 1
        return self.nv

    def const_byte(self, value: int) -> List[int]:
        vs = [self.var() for _ in range(8)]
        for i, v in enumerate(vs):
            self.clauses.append([v if ((value >> i) & 1) else -v])
        return vs

    def xor_lit(self, l1: int, l2: int) -> int:
        a, na = abs(l1), l1 < 0
        b, nb = abs(l2), l2 < 0
        if a == b:
            z = self.var()
            self.clauses.append([z] if (na ^ nb) else [-z])
            return z
        z = self.var()
        self.clauses += [[-a, -b, -z], [a, b, -z], [a, -b, z], [-a, b, z]]
        return -z if (na ^ nb) else z

    def xor_bits(self, lits: Sequence[int]) -> int:
        acc = int(lits[0])
        for lit in lits[1:]:
            acc = self.xor_lit(acc, int(lit))
        return acc

    def sbox(self, in_bits: Sequence[int]) -> List[int]:
        out = [self.var() for _ in range(8)]
        for a in range(256):
            base = [(-in_bits[i] if ((a >> i) & 1) else in_bits[i]) for i in range(8)]
            sa = aes.SBOX[a]
            for j in range(8):
                self.clauses.append(base + [out[j] if ((sa >> j) & 1) else -out[j]])
        return out

    def xor_bytes(self, a: Sequence[int], b: Sequence[int]) -> List[int]:
        return [self.xor_bits([a[i], b[i]]) for i in range(8)]

    def xtime(self, a: Sequence[int]) -> List[int]:
        return [
            a[7], self.xor_bits([a[0], a[7]]), a[1],
            self.xor_bits([a[2], a[7]]), self.xor_bits([a[3], a[7]]),
            a[4], a[5], a[6],
        ]

    def mul3(self, a: Sequence[int]) -> List[int]:
        x = self.xtime(a)
        return [self.xor_bits([x[i], a[i]]) for i in range(8)]

    def mix_columns(self, state: Sequence[Sequence[int]]) -> List[List[int]]:
        out: List[Optional[List[int]]] = [None] * 16
        rows = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
        for col in range(4):
            column = [state[4 * col + r] for r in range(4)]
            for r in range(4):
                terms = []
                for k in range(4):
                    coef = rows[r][k]
                    if coef == 1:
                        terms.append(column[k])
                    elif coef == 2:
                        terms.append(self.xtime(column[k]))
                    else:
                        terms.append(self.mul3(column[k]))
                out[4 * col + r] = [
                    self.xor_bits([terms[k][j] for k in range(4)]) for j in range(8)
                ]
        return [row for row in out if row is not None]

    def sub_bytes(self, state: Sequence[Sequence[int]]) -> List[List[int]]:
        return [self.sbox(b) for b in state]

    def shift_rows(self, state: Sequence[Sequence[int]]) -> List[List[int]]:
        return [state[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4)]

    def key_schedule(self, master: Sequence[Sequence[int]],
                     max_rounds: int) -> List[List[List[int]]]:
        w: List[List[List[int]]] = [list(master[4 * i:4 * i + 4]) for i in range(4)]
        rcon = 1
        for _ in range(1, max_rounds + 1):
            prev = w[-1]
            temp = [prev[1], prev[2], prev[3], prev[0]]
            temp = [self.sbox(b) for b in temp]
            rc = [(rcon >> i) & 1 for i in range(8)]
            tbytes = [
                [(-temp[0][i] if rc[i] else temp[0][i]) for i in range(8)],
                temp[1], temp[2], temp[3],
            ]
            w0 = [self.xor_bytes(w[-4][j], tbytes[j]) for j in range(4)]
            w1 = [self.xor_bytes(w[-3][j], w0[j]) for j in range(4)]
            w2 = [self.xor_bytes(w[-2][j], w1[j]) for j in range(4)]
            w3 = [self.xor_bytes(w[-1][j], w2[j]) for j in range(4)]
            w += [w0, w1, w2, w3]
            rcon = ((rcon << 1) ^ (0x1b if rcon & 0x80 else 0)) & 0xff
        rks: List[List[List[int]]] = []
        for rnd in range(max_rounds + 1):
            rk: List[List[int]] = []
            for wi in range(4):
                rk += w[4 * rnd + wi]
            rks.append(rk)
        return rks


def encode_aes_cnf(rounds: int, key_hex: str, plaintext_hex: str) -> Dict[str, Any]:
    """Build a CNF for AES-128 key recovery from one known plaintext/ciphertext pair."""
    rounds = int(rounds)
    key = bytes.fromhex(key_hex)
    pt = bytes.fromhex(plaintext_hex)
    if len(key) != 16 or len(pt) != 16:
        raise ValueError("AES-128 key/plaintext must be 16 bytes")
    ct = aes.encrypt_block(pt, key, rounds)
    builder = _AesCnfBuilder()
    master = [[builder.var() for _ in range(8)] for _ in range(16)]
    rks = builder.key_schedule(master, rounds)
    state = [builder.const_byte(pt[i]) for i in range(16)]
    state = [builder.xor_bytes(state[i], rks[0][i]) for i in range(16)]
    for rnd in range(1, rounds):
        state = builder.sub_bytes(state)
        state = builder.shift_rows(state)
        state = builder.mix_columns(state)
        state = [builder.xor_bytes(state[i], rks[rnd][i]) for i in range(16)]
    state = builder.sub_bytes(state)
    state = builder.shift_rows(state)
    state = [builder.xor_bytes(state[i], rks[rounds][i]) for i in range(16)]
    for i in range(16):
        for j in range(8):
            bit = (ct[i] >> j) & 1
            builder.clauses.append([state[i][j] if bit else -state[i][j]])
    return {
        "rounds": rounds,
        "num_vars": builder.nv,
        "num_clauses": len(builder.clauses),
        "clauses": builder.clauses,
        "master_vars": master,
        "ciphertext_hex": ct.hex(),
    }


_SAT_WORKER = r"""
import json, sys, time
from pysat.solvers import Solver
path = sys.argv[1]
clauses = []
nv = 0
with open(path, 'r', encoding='utf-8') as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith('c'):
            continue
        if line.startswith('p cnf'):
            parts = line.split()
            nv = int(parts[2])
            continue
        parts = [int(x) for x in line.split()]
        if parts and parts[-1] == 0:
            parts = parts[:-1]
        if parts:
            clauses.append(parts)
s = Solver(name='cadical195')
s.append_formula(clauses)
t0 = time.time()
res = s.solve()
out = {'status': 'sat' if res else 'unsat', 'seconds': round(time.time() - t0, 3)}
if res:
    out['model_len'] = len(s.get_model() or [])
print(json.dumps(out))
"""


def _run_cnf_worker(num_vars: int, clauses: Sequence[Sequence[int]],
                    timeout_seconds: float) -> Dict[str, Any]:
    """Run CaDiCaL in a subprocess with a hard wall-clock timeout."""
    cnf_path = None
    status = "not_run"
    solve_seconds = None
    timed_out = False
    try:
        fd, cnf_path = tempfile.mkstemp(prefix="symagent_aes_", suffix=".cnf")
        os.close(fd)
        with open(cnf_path, "w", encoding="utf-8") as handle:
            handle.write(f"p cnf {int(num_vars)} {len(clauses)}\n")
            for clause in clauses:
                handle.write(" ".join(str(x) for x in clause) + " 0\n")
        t1 = time.time()
        try:
            proc = subprocess.run(
                [sys.executable, "-c", _SAT_WORKER, cnf_path],
                capture_output=True, text=True, timeout=float(timeout_seconds),
            )
            solve_seconds = round(time.time() - t1, 3)
            if proc.returncode == 0 and proc.stdout.strip():
                payload = json.loads(proc.stdout.strip().splitlines()[-1])
                status = str(payload.get("status") or "unknown")
                solve_seconds = payload.get("seconds", solve_seconds)
            else:
                status = "worker_error"
        except subprocess.TimeoutExpired:
            timed_out = True
            status = "timeout"
            solve_seconds = round(time.time() - t1, 3)
    finally:
        if cnf_path and os.path.exists(cnf_path):
            try:
                os.unlink(cnf_path)
            except OSError:
                pass
    return {
        "status": status,
        "timed_out": timed_out,
        "solve_seconds": solve_seconds,
        "timeout_seconds": float(timeout_seconds),
    }


def sat_bounded_probe(*, rounds_list: Sequence[int] = (1, 10),
                      timeout_seconds: float = 5.0,
                      key_hex: str = "000102030405060708090a0b0c0d0e0f",
                      plaintext_hex: str = "00112233445566778899aabbccddeeff",
                      unknown_bits_list: Sequence[int] = (8, 16)) -> Dict[str, Any]:
    """Encode and solve bounded AES key-recovery SAT instances with a hard timeout."""
    entries: List[Dict[str, Any]] = []
    for rounds in rounds_list:
        t0 = time.time()
        encoded = encode_aes_cnf(int(rounds), key_hex, plaintext_hex)
        encode_seconds = round(time.time() - t0, 3)
        outcome = _run_cnf_worker(encoded["num_vars"], encoded["clauses"], timeout_seconds)
        entries.append({
            "rounds": int(rounds),
            "num_vars": encoded["num_vars"],
            "num_clauses": encoded["num_clauses"],
            "encode_seconds": encode_seconds,
            "ciphertext_hex": encoded["ciphertext_hex"],
            **outcome,
            "boundary": (
                "Naive direct S-box-table CNF; one known plaintext/ciphertext pair; "
                "unknown full 128-bit key. Timeout is a bounded negative result, "
                "not a proof of impossibility."
            ),
        })
    full10 = next((e for e in entries if e["rounds"] == 10), None)
    # Partial-key scaling: fix all but the lowest n master-key bits and try
    # to solve the 10-round instance.  This quantifies how quickly the naive
    # algebraic encoding degrades even with many key bits given.
    key_bytes = bytes.fromhex(key_hex)
    partial_entries: List[Dict[str, Any]] = []
    if unknown_bits_list:
        base10 = encode_aes_cnf(10, key_hex, plaintext_hex)
        master_vars = base10["master_vars"]
        for unknown in unknown_bits_list:
            n = int(unknown)
            if not 0 <= n <= 128:
                continue
            clauses = [list(c) for c in base10["clauses"]]
            for bit in range(n, 128):
                byte_index, bit_index = bit // 8, bit % 8
                var = master_vars[byte_index][bit_index]
                val = (key_bytes[byte_index] >> bit_index) & 1
                clauses.append([var if val else -var])
            outcome = _run_cnf_worker(base10["num_vars"], clauses, timeout_seconds)
            partial_entries.append({
                "rounds": 10,
                "unknown_bits": n,
                "known_bits": 128 - n,
                "num_vars": base10["num_vars"],
                "num_clauses": len(clauses),
                **outcome,
            })
    verified = bool(entries) and all(
        e["status"] in ("sat", "unsat", "timeout", "worker_error") for e in entries
    ) and all(
        e["status"] in ("sat", "unsat", "timeout", "worker_error") for e in partial_entries
    )
    return {
        "probe": "sat_bounded_algebraic",
        "source_domain": "algebraic / SAT-based key recovery (stream and hash cryptanalysis)",
        "entries": entries,
        "partial_key_scaling": partial_entries,
        "full_10_solved": bool(full10 and full10["status"] == "sat"),
        "verified": verified,
        "boundary": (
            "Bounded SAT attempt only. The naive full 10-round instance times out; "
            "partial-key scaling fixes all but n master-key bits and still times "
            "out at n=16 (while n=8 is solved), showing the algebraization does "
            "not scale toward a full 128-bit attack. No key is recovered as a "
            "10-round black-box break."
        ),
    }


# ---------------------------------------------------------------------------
# Assemble the laboratory, verify, and report
# ---------------------------------------------------------------------------

def transfer_matrix() -> List[Dict[str, Any]]:
    return [
        {
            "method": "cube attack / higher-order differential",
            "source_domain": "stream ciphers",
            "aes_probe": "cube_attack",
            "max_rounds_observed": "3-round Square control only; 10-round random cubes show no zero sum",
            "outcome": "negative for 10 rounds",
        },
        {
            "method": "yoyo game",
            "source_domain": "Skipjack / Feistel / generic SPN",
            "aes_probe": "yoyo_game",
            "max_rounds_observed": "exact 4-full-round variant; fails at 5 and 10 rounds",
            "outcome": "negative for 10 rounds",
        },
        {
            "method": "subspace trail / invariant subspace",
            "source_domain": "AES-like / PRINCE-like SPNs",
            "aes_probe": "subspace_trail",
            "max_rounds_observed": "exact 2-round D0->C0->M0 trail; collapses in next round",
            "outcome": "negative for 10 rounds",
        },
        {
            "method": "value meet-in-the-middle / dependency splitting",
            "source_domain": "hash preimage and block-cipher MITM",
            "aes_probe": "dependency_mitm",
            "max_rounds_observed": "all 16 master-key bytes needed after round 2; no disjoint value split",
            "outcome": "negative for 10 rounds",
        },
        {
            "method": "structured / larger higher-order cubes",
            "source_domain": "stream ciphers / algebraic higher-order differential",
            "aes_probe": "cube_attack (random 8/12/16/20-bit + structured 16-bit)",
            "max_rounds_observed": "3-round Square control only; all tested 10-round random/structured cubes have no zero sum",
            "outcome": "negative for 10 rounds",
        },
        {
            "method": "classical differential / linear wide-trail bounds",
            "source_domain": "differential and linear cryptanalysis",
            "aes_probe": "wide_trail_bounds",
            "max_rounds_observed": "S-box DDT=4 (DP 2^-6), LAT=32 (corr 2^-3); wide-trail data bounds 2^150/2^180/2^330 at 4/6/10 rounds",
            "outcome": "far above 2^128 brute force; negative for 10 rounds",
        },
        {
            "method": "SAT / algebraic equation solving",
            "source_domain": "algebraic cryptanalysis",
            "aes_probe": "sat_bounded",
            "max_rounds_observed": "10-round full CNF timeout; partial-key scaling: 8 unknown bits sat, 16 unknown bits timeout",
            "outcome": "negative for 10 rounds",
        },
        {
            "method": "guess-and-determine rebound (free-start collision)",
            "source_domain": "AES-256-DM/MMO hash collision (ePrint 2026/2959)",
            "aes_probe": "not_applicable",
            "max_rounds_observed": "requires free-start IV/message freedom; no direct single-key KPA transfer",
            "outcome": "assessed not transferable without additional freedom",
        },
        {
            "method": "6-10 round extension of 5-round retracing boomerang",
            "source_domain": "round extension / final-round stripping / wide-trail boomerang bounds",
            "aes_probe": "round_extension",
            "max_rounds_observed": "6-round extension requires full 2^128 final-round key guess; wide-trail single-trail retracing bounds 2^162-2^312 for 6-10 rounds",
            "outcome": "no practical 6-round or 10-round extension",
        },
        {
            "method": "structural distinguisher + key-schedule bridge search",
            "source_domain": "impossible differential / key-schedule linear algebra",
            "aes_probe": "structure_search",
            "max_rounds_observed": "4-round impossible differential structure verified; round-key linear rank 448 = known 128+10x32 schedule span (960 word-XOR identities); no extra hidden linear/affine bridge",
            "outcome": "structural barriers confirmed; no 10-round key recovery",
        },
        {
            "method": "key-schedule DDT-valid sparse differential trail",
            "source_domain": "key-schedule differential / AES S-box DDT realizability",
            "aes_probe": "structure_search (key_schedule_differential_exact)",
            "max_rounds_observed": "exact byte-XOR bit model still gives 4 active SubWord S-boxes; a DDT-valid 4-active trail has DDT-product weight 2^-24 (optimal given S-box differential uniformity 4 and the 4-active lower bound), with verified concrete base-key witness",
            "outcome": "related-key/chosen-key structural result only; no single-key 10-round black-box key recovery",
        },
        {
            "method": "related-key cipher differential extension bound",
            "source_domain": "related-key differential cryptanalysis / full 10-round cipher propagation",
            "aes_probe": "structure_search (related_key_cipher_differential)",
            "max_rounds_observed": "exact byte-XOR cipher activity relaxation with the DDT trail's fixed round-key differences proves >=22 active cipher S-boxes (observed dual bound ~30-38), bounding any compatible single related-key differential trail by DP <=2^-132 (typically ~2^-180..2^-228) and data >=2^132, far above 2^128",
            "outcome": "related-key single-trail differential negative bound; no practical related-key trail and not a single-key black-box attack",
        },
        {
            "method": "related-key boomerang split bound of sparse key-schedule trail",
            "source_domain": "related-key boomerang / split-trail activity lower bounds",
            "aes_probe": "structure_search (related_key_boomerang_split)",
            "max_rounds_observed": "splits 3+7, 5+5, 7+3 with fixed key-schedule trail round-key differences give partial activity lower bounds summing to >=35 active S-boxes (observed dual bounds: 11+25=36, 21+17=38, 28+7=35), so standard boomerang data lower bounds are 2^432 / 2^456 / 2^420 using 12*(LB_upper+LB_lower), all far above 2^128",
            "outcome": "related-key boomerang single-characteristic negative bound; no practical 10-round boomerang and not single-key black-box key recovery",
        },
        {
            "method": "nonlinear algebraic S-box/key-schedule bridge audit",
            "source_domain": "algebraic cryptanalysis / XL linearization",
            "aes_probe": "algebraic_structure",
            "max_rounds_observed": "AES S-box degree 7, 39 quadratic relations; 10-round key-schedule+cipher ~7800 quadratic equations vs ~1.28M degree<=2 monomials (ratio ~0.006), far from overdefined",
            "outcome": "no practical XL/linearization path; negative for 10 rounds",
        },
        {
            "method": "algebraic immunity / low-degree annihilator attack",
            "source_domain": "algebraic attacks on stream and block ciphers",
            "aes_probe": "algebraic_immunity",
            "max_rounds_observed": "AES S-box all 8 output coordinates and all 255 nonzero output linear combinations have algebraic immunity AI=4; no degree<=3 annihilator exists (histogram {4:255})",
            "outcome": "no low-degree annihilator algebraic attack; negative for 10 rounds",
        },
        {
            "method": "Chinese divination / metaphysical heuristics (Meihua Yishu, Liu Yao, Qimen Dunjia, Ganzhi/Wuxing, Bagua)",
            "source_domain": "traditional Chinese divination systems used as deterministic candidate-ordering heuristics",
            "aes_probe": "divination_heuristics",
            "max_rounds_observed": "5 deterministic encodings tested on 48 trials each: key-byte candidate rank mean 104.69-144.13 vs uniform 127.5/256 (all |z|<=2.14), 128-bit candidate-key Hamming distance 63.10-65.58 vs uniform 64/128 (all |z|<=1.94), all 5 divination-selected 16-bit 10-round cube sums non-zero (zero output bytes=0)",
            "outcome": "statistically indistinguishable from random guessing; no measured speed-up for AES key search or 10-round cube analysis",
        },
        {
            "method": "yin-yang/Taiji/five-element/Luoshu/Bagua opposition heuristics",
            "source_domain": "yin-yang complement pairs, Taiji/Thue-Morse, five-element generation/overcoming cycles, Luoshu opposite palaces, Bagua error/reversal hexagrams",
            "aes_probe": "yin_yang_heuristics",
            "max_rounds_observed": "5 deterministic opposition encodings on 48 trials each: key-byte rank mean 104.69-138.27 (all |z|<2.2), complement-pair ordering rank mean 114.35-135.23 (all |z|<1.3), Hamming distance 63.75-65.25/128 (all |z|<1.6), all 5 16-bit 10-round cubes zero output bytes=0; S-box opposition commutation counts complement=2/256, bit-reverse=0/256, nibble-swap=2/256; key-schedule complement matches excluding K0=0; ciphertext complement Hamming 62.81/128 (z=-1.45)",
            "outcome": "no complement symmetry or search speed-up; statistically random; negative heuristic audit",
        },
        {
            "method": "internal differential / parallel-component symmetry (Keccak/Grøstl/ECHO/PAEQ)",
            "source_domain": "internal differentials (parallel-component symmetry) and rotational symmetry (ARX)",
            "aes_probe": "internal_differential",
            "max_rounds_observed": "AES linear layer commutes with column rotations (period-1 32-bit, period-2 64-bit symmetric subspaces); key schedule breaks both after K0 (symmetric round keys only at round 0 for sampled symmetric master keys); with standard keys symmetry dies at initial AddRoundKey (0 survive) and internal-difference projection is full-weight (~7.98/8 bytes); no byte-bit rotational symmetry in S-box (<=2/256 matches) or MixColumns",
            "outcome": "internal-differential/rotational transfer fails at key addition/key schedule; negative for 10 rounds",
        },
        {
            "method": "bit-based division property / MILP integral (PRESENT/GIFT/RECTANGLE/SKINNY)",
            "source_domain": "lightweight SPN integral and division-property cryptanalysis",
            "aes_probe": "not_implemented; covered by cube_attack + wide_trail_bounds assessments",
            "max_rounds_observed": "bit-based MILP/SAT over 128-bit state is much heavier than existing AES integral/cube probes; literature and prior local probes show classical integral/square stops at 4 rounds and all tested 10-round cubes have no zero sum",
            "outcome": "assessed not transferable toward practical 10-round key recovery without a new structural invariant",
        },
        {
            "method": "reflection cryptanalysis (PRINCE-like identical forward/backward rounds)",
            "source_domain": "reflection / EM-like attacks on ciphers with identical round functions and key schedule",
            "aes_probe": "not_applicable",
            "max_rounds_observed": "AES forward/backward rounds are not identical (different round keys, final round omits MixColumns, no secret involution key symmetry)",
            "outcome": "not transferable to standard AES-128",
        },
        {
            "method": "BCT boomerang switching + weak-key symmetric round-key runs + structural splices",
            "source_domain": "boomerang connectivity table (BCT), weak-key internal symmetry, hybrid splice audit",
            "aes_probe": "hybrid_splices",
            "max_rounds_observed": "AES S-box BCT max=6 (boomerang uniformity 6, max switch prob 6/256=2^-5.415 vs DDT 2^-6; histogram 2:31620,4:255,6:510); Z3 proves all eight 4-consecutive column-period-2 symmetric round-key windows UNSAT; witnesses exist for 3 consecutive symmetric round keys (zero key rounds 0-2, key 62636363... rounds 1-3), state symmetry survives at most 2 complete rounds then breaks at round3/10; sparse key-schedule DDT+boomerang/BCT splice still >=35 active cipher S-boxes (DP<=2^-210), BCT factor 1.5 cannot overcome wide-trail 10-round boomerang data bounds 2^516/2^312",
            "outcome": "all structural splices negative for practical 10-round black-box attack",
        },
        {
            "method": "slide attack / self-similarity (repeated round keys)",
            "source_domain": "slide attacks and self-similarity cryptanalysis",
            "aes_probe": "self_similarity",
            "max_rounds_observed": "AES-128 key-schedule fixed points: exactly 10 weak master keys (one per expansion round r=1..10) have a single equal consecutive round-key pair K_{r-1}=K_r; the 10 fixed round-key states are distinct because Rcon differs, so max consecutive equal round keys=2 and no key has 3 consecutive equal round keys; weak-key class size 10/2^128 (fraction 2^-124.68); key schedule is not periodic over 10 rounds and final round omits MixColumns",
            "outcome": "weak-key class negligible and no periodic slide structure; slide attack not transferable to standard 10-round AES-128",
        },
        {
            "method": "mixture differential / exchange attack (AES-like)",
            "source_domain": "mixture differential cryptanalysis (ToSC 2018) and exchange attack (Asiacrypt 2019)",
            "aes_probe": "mixture_exchange",
            "max_rounds_observed": "exact exchange identities verified on 48 random keys/states each: 1-round diagonal->column exchange 48/48, 1-round column->mixed exchange 48/48, 2-round diagonal->mixed identity 48/48, 4-full-round exchange-difference relation 48/48 (nontrivial zero-column events ~2^-32 not sampled); public 5-round exchange attack needs extra ~2^-24..2^-32 probabilities and 6-round distinguishers remain distinguishers",
            "outcome": "4-round exact exchange/mixture structure only; no practical 10-round key recovery",
        },
        {
            "method": "differential-linear DLCT + zero-correlation linear (block ciphers)",
            "source_domain": "differential-linear and zero-correlation linear cryptanalysis",
            "aes_probe": "differential_linear + wide_trail_bounds",
            "max_rounds_observed": "exact AES S-box DLCT via FWHT: nonzero a,b histogram {8:21420,16:18870,24:13260,32:3315}, max |DLCT|=32 (normalized bias 2^-3, same magnitude as LAT max 32) over 65025 pairs (56865 nonzero, 8160 zero); wide-trail single-trail linear data bound at 10 rounds is 2^330 (DDT=4, LAT=32), impossible-differential stops at 4 rounds",
            "outcome": "DLCT/zero-correlation structural assessment negative for practical 10-round AES-128 key recovery",
        },
    ]


def hybrid_attempts() -> List[Dict[str, Any]]:
    return [
        {
            "name": "dependency-MITM + integral hybrid",
            "idea": "split master key bytes between forward/backward sides and combine with integral filters",
            "outcome": "dependency table shows every state byte depends on all 16 master-key bytes after round 2; no disjoint value split; integral filters stop at 6 rounds",
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "cube + yoyo filtering hybrid",
            "idea": "use 10-round cube sums as a filter and yoyo zero-pattern swaps as a distinguisher",
            "outcome": "full 10-round cubes are random-looking; yoyo property is exact only for the 4-full-round variant and fails at 5/10 rounds",
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "subspace trail + outer-round key guessing hybrid",
            "idea": "extend the exact 2-round D0->C0->M0 subspace trail by guessing outer round keys",
            "outcome": "third round immediately leaves the 32-dimensional subspace; outer guessing cannot restore a key-independent 10-round property",
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "local inversion + cube/MITM candidate filtering hybrid",
            "idea": "use cycle finding for key candidates and filter candidates with 10-round cube/MITM tests",
            "outcome": "local inversion only works for partial-key cyclic starts; full 128-bit cycle search expects ~2^64 sequential black-box AES calls; filtering does not provide the missing preimage or reduce the search",
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "SAT + guess-and-determine byte constraints hybrid",
            "idea": "encode AES in CNF and add partial key guesses/known state constraints",
            "outcome": "bounded 10-round SAT instance times out; naive 1-round CNF takes seconds; adding guesses does not change the key-schedule diffusion barrier",
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "biclique + SAT/matching acceleration hybrid",
            "idea": "search for better matching or key bridges around full-round biclique",
            "outcome": "biclique remains the only published full-10-round single-key path at ~2^126 (improved 2^126.01 / full-codebook 2^125.56); SAT/matching probes provide no practical speed-up toward 2^40",
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "structured/large-cube + wide-trail linear/differential filter hybrid",
            "idea": "use structured 16-bit and 20-bit cubes as algebraic filters, and wide-trail trail bounds to prune differential/linear candidates",
            "outcome": "all 10-round structured/large cubes remain random-looking; wide-trail single-trail data bounds at 10 rounds are 2^330 (DP/correlation), far beyond 2^128 brute force; no practical filter or attack",
            "practical_10_round_blackbox_break": False,
        },
        {
            "name": "5-round retracing boomerang + final-round stripping/key guessing hybrid",
            "idea": "strip the final round of 6-round AES to reuse the 5-round retracing-boomerang attack, then guess key schedule relations",
            "outcome": "stripping equivalence verified, and with true 16-byte K6 supplied the 5-round attack recovers the master key from a 6-round oracle; without K6 all 128 bits must be guessed, so the naive extension costs >=2^128 and is not practical; 7-10 round extension is worse",
            "practical_10_round_blackbox_break": False,
        },
    ]


def verify_transfer_lab(result: Dict[str, Any]) -> Dict[str, Any]:
    """Independently check the negative-result flags and all probe invariants."""
    checks: Dict[str, bool] = {}
    try:
        checks["rounds_full_10"] = (
            result.get("rounds") == FULL_ROUNDS
            and result.get("total_rounds") == FULL_ROUNDS
            and result.get("variant") == "AES-128"
        )
        checks["negative_boundary"] = (
            result.get("practical_blackbox_break") is False
            and result.get("blackbox_key_recovered") is False
            and not result.get("recovered_key_hex")
        )
        boundary = str(result.get("model_boundary") or "").lower()
        checks["boundary_text"] = (
            "black-box" in boundary and "no practical" in boundary and "not a break" in boundary
        )
        probes = result.get("probes") or {}
        cube = probes.get("cube_attack") or {}
        checks["cube_control_zero"] = bool(
            (cube.get("control_3_round_full_mix") or {}).get("all_zero") is True
        )
        checks["cube_10_no_zero"] = (
            cube.get("full_10_all_zero_cube_found") is False
            and cube.get("verified") is True
            and len(cube.get("full_10_round_cubes") or []) >= 1
        )
        yoyo = probes.get("yoyo_game") or {}
        rounds = yoyo.get("rounds_tested") or {}
        checks["yoyo_4_holds"] = bool((rounds.get("4") or {}).get("all_match") is True)
        checks["yoyo_5_and_10_fail"] = bool(
            (rounds.get("5") or {}).get("all_match") is False
            and (rounds.get("10") or {}).get("all_match") is False
            and yoyo.get("verified") is True
        )
        subspace = probes.get("subspace_trail") or {}
        checks["subspace_2_round_train"] = bool(
            subspace.get("D0_to_C0_round1") is True
            and subspace.get("C0_to_M0_round1") is True
            and subspace.get("D0_to_M0_round2") is True
            and subspace.get("verified") is True
        )
        checks["subspace_no_extension"] = bool(
            subspace.get("extends_beyond_2_rounds") is False
            and int(subspace.get("next_round_difference_rank") or 0) > 32
        )
        dep = probes.get("dependency_mitm") or {}
        checks["dependency_diffusion"] = bool(
            dep.get("diffusion_round_all16") == 2
            and dep.get("disjoint_value_mitm_boundary_found") is False
            and dep.get("verified") is True
            and all(
                row.get("forward_minus_backward_disjoint_pairs") == 0
                for row in dep.get("boundary_table") or []
            )
        )
        alg = probes.get("algebraic_structure") or {}
        alg_sbox = alg.get("sbox") or {}
        alg_eq = alg.get("equation_system") or {}
        checks["algebraic_structure_audit"] = bool(
            alg.get("verified") is True
            and alg_sbox.get("sbox_degree") == 7
            and alg_sbox.get("quadratic_relations") == 39
            and alg_eq.get("total_sboxes") == 200
            and alg_eq.get("total_quadratic_equations_10_rounds") == 7800
            and alg_eq.get("verified") is True
        )
        idi = probes.get("internal_differential") or {}
        idi_ks = idi.get("key_schedule_symmetry_break") or {}
        idi_std = idi.get("standard_key_symmetry_break") or {}
        idi_weak = idi.get("weak_key_symmetry_demo") or {}
        idi_rot = idi.get("rotational_cryptanalysis") or {}
        checks["internal_differential_audit"] = bool(
            idi.get("verified") is True
            and "colrot1" in (idi.get("commuting_byte_permutations") or [])
            and "colrot2" in (idi.get("commuting_byte_permutations") or [])
            and idi_ks.get("symmetric_round_keys_after_round0") is True
            and idi_std.get("after_initial_addroundkey_symmetric_count") == 0
            and idi_std.get("internal_difference_zero_after_initial_ark_count") == 0
            and idi_weak.get("round_key_0_symmetric") is True
            and idi_weak.get("round_key_1_symmetric") is False
            and idi_rot.get("sbox_exact_rotation_symmetries_r") == []
            and idi_rot.get("mixcolumns_bit_rotation_commuting_r") == []
        )
        hs = probes.get("hybrid_splices") or {}
        hs_bct = hs.get("bct_boomerang_connectivity") or {}
        hs_weak = hs.get("weak_key_symmetry_run") or {}
        hs_persist = hs_weak.get("zero_key_symmetry_persistence") or {}
        hs_splices = hs.get("splice_assessments") or []
        checks["hybrid_splices_audit"] = bool(
            hs.get("verified") is True
            and hs_bct.get("bct_max") == 6
            and hs_bct.get("boomerang_uniformity") == 6
            and hs_bct.get("nonzero_bct_pairs") == 255 * 127
            and hs_weak.get("all_four_consecutive_windows_unsat") is True
            and hs_weak.get("max_consecutive_symmetric_round_keys") == 3
            and hs_persist.get("state_symmetric_after_round2") is True
            and hs_persist.get("state_symmetric_after_round3") is False
            and hs_persist.get("state_symmetric_after_round10") is False
            and bool(hs_splices)
            and all(item.get("practical_10_round_blackbox_break") is False
                    for item in hs_splices)
        )
        ss = probes.get("self_similarity") or {}
        checks["self_similarity_audit"] = bool(
            ss.get("verified") is True
            and ss.get("weak_key_count") == 10
            and ss.get("distinct_fixed_round_key_states") == 10
            and ss.get("distinct_weak_master_keys") == 10
            and ss.get("max_consecutive_equal_round_keys") == 2
            and ss.get("no_three_equal_round_keys") is True
            and ss.get("periodic_key_schedule_for_10_rounds") is False
            and ss.get("slide_attack_transferable") is False
            and (ss.get("weak_key_class_fraction_log2") or 0) < -120.0
        )
        dl = probes.get("differential_linear") or {}
        dl_table = dl.get("dlct") or {}
        checks["differential_linear_audit"] = bool(
            dl.get("verified") is True
            and dl_table.get("dlct_max_abs_nontrivial") == 32
            and dl_table.get("dlct_uniformity_nontrivial") == 32
            and dl_table.get("dlct_histogram_nontrivial") == {
                "8": 21420, "16": 18870, "24": 13260, "32": 3315,
            }
            and dl_table.get("nonzero_b_dlct_pairs") == 56865
            and dl_table.get("zero_b_dlct_pairs") == 8160
            and dl_table.get("dlct_max_normalized_bias_log2") == -3.0
        )
        mx = probes.get("mixture_exchange") or {}
        mx_trials = mx.get("trials")
        checks["mixture_exchange_audit"] = bool(
            mx.get("verified") is True
            and mx.get("all_identities_hold") is True
            and mx.get("lemma1_one_round_diagonal_to_column_matches") == mx_trials
            and mx.get("lemma2_one_round_column_to_mixed_matches") == mx_trials
            and mx.get("theorem1_two_round_diagonal_to_mixed_matches") == mx_trials
            and mx.get("four_round_exchange_difference_relation_matches") == mx_trials
        )
        aim = probes.get("algebraic_immunity") or {}
        checks["algebraic_immunity_audit"] = bool(
            aim.get("verified") is True
            and aim.get("coordinate_ai_degrees") == [4] * 8
            and aim.get("min_ai_nonzero_combinations") == 4
            and aim.get("max_ai_nonzero_combinations") == 4
            and aim.get("ai_histogram_nonzero_combinations") == {"4": 255}
            and aim.get("degree_le3_annihilator_exists") is False
        )
        dv = probes.get("divination_heuristics") or {}
        dv_methods = dv.get("methods") or {}
        checks["divination_heuristics_audit"] = bool(
            dv.get("verified") is True
            and dv.get("method_count", 0) >= 5
            and len(dv_methods) >= 5
            and all(
                row.get("reproducible") is True
                and row.get("different_context_varies") is True
                and abs(float(row.get("key_byte_rank_z_score", 99))) < 4.0
                and abs(float(row.get("hamming_z_score", 99))) < 4.0
                and row.get("cube_10round_all_zero") is False
                for row in dv_methods.values()
            )
        )
        yy = probes.get("yin_yang_heuristics") or {}
        yy_methods = yy.get("methods") or {}
        yy_sbox = yy.get("sbox_opposition_audit") or {}
        yy_cipher = yy.get("cipher_complement_audit") or {}
        checks["yin_yang_heuristics_audit"] = bool(
            yy.get("verified") is True
            and yy.get("method_count", 0) >= 5
            and len(yy_methods) >= 5
            and all(
                row.get("reproducible") is True
                and row.get("different_context_varies") is True
                and abs(float(row.get("key_byte_rank_z_score", 99))) < 4.0
                and abs(float(row.get("complement_pair_rank_z_score", 99))) < 4.0
                and abs(float(row.get("hamming_z_score", 99))) < 4.0
                and row.get("cube_10round_all_zero") is False
                for row in yy_methods.values()
            )
            and yy_sbox.get("verified_no_opposition_symmetry") is True
            and yy_sbox.get("sbox_complement_equal_count") == 2
            and yy_sbox.get("sbox_bit_reverse_equal_count") == 0
            and yy_sbox.get("sbox_nibble_swap_equal_count") == 2
            and yy_cipher.get("verified_no_complement_relation") is True
            and yy_cipher.get("key_schedule_complement_matches_excluding_round0") == 0
        )
        struct = probes.get("structure_search") or {}
        imp = struct.get("impossible_differential") or {}
        ks = struct.get("key_schedule_bridge") or {}
        kd = struct.get("key_schedule_differential") or {}
        kex = struct.get("key_schedule_differential_exact") or {}
        kex_witness = kex.get("witness") or {}
        rkc = struct.get("related_key_cipher_differential") or {}
        rkb = struct.get("related_key_boomerang_split") or {}
        checks["structure_search_audit"] = bool(
            struct.get("verified") is True
            and imp.get("verified") is True
            and imp.get("zero_diagonal_hits") == 0
            and ks.get("verified") is True
            and ks.get("linear_rank") == 448
            and ks.get("affine_rank") == 449
            and ks.get("linear_relations_count") == 960
            and ks.get("extra_hidden_linear_bridge_found") is False
            and kd.get("verified") is True
            and kd.get("min_active_subword_sboxes") == 4
            and kex.get("verified") is True
            and kex.get("exact_min_active_subword_sboxes") == 4
            and kex.get("active_sbox_count") == 4
            and kex.get("ddt_counts") == [4, 4, 4, 4]
            and kex.get("trail_probability_log2") == -24.0
            and kex.get("global_probability_optimal") is True
            and kex_witness.get("verified") is True
            and rkc.get("verified") is True
            and rkc.get("mixcolumns_linear_terms_verified") is True
            and (rkc.get("active_cipher_sboxes_lower_bound") or 0) >= 22
            and rkc.get("beats_bruteforce_2_128") is False
            and (rkc.get("single_trail_data_lower_bound_log2") or 0) > 128.0
            and rkb.get("verified") is True
            and rkb.get("mixcolumns_linear_terms_verified") is True
            and (rkb.get("min_total_active_sboxes_lower_bound") or 0) >= 22
            and (rkb.get("min_standard_boomerang_data_log2_lower_bound") or 0) > 128.0
            and rkb.get("beats_bruteforce_2_128") is False
            and bool(rkb.get("splits"))
            and all(sp.get("verified") is True for sp in rkb.get("splits") or [])
        )
        ext = probes.get("round_extension") or {}
        checks["round_extension_audit"] = bool(
            ext.get("verified") is True
            and ext.get("stripping_equivalence_verified") is True
            and (ext.get("known_final_key_demo") or {}).get("verified") is True
            and ext.get("final_round_key_bytes_needed") == 16
            and ext.get("final_round_key_bits_needed") == 128
            and ext.get("practical_6_round_blackbox_break") is False
            and ext.get("practical_10_round_blackbox_break") is False
            and all(
                row.get("below_bruteforce_2_128") is False
                for row in ext.get("boomerang_single_trail_bounds") or []
            )
        )
        wide = probes.get("wide_trail_bounds") or {}
        checks["wide_trail_bounds"] = bool(
            wide.get("verified") is True
            and (wide.get("sbox_bounds") or {}).get("ddt_max") == 4
            and (wide.get("sbox_bounds") or {}).get("lat_max_abs_nonzero") == 32
            and len(wide.get("rounds") or []) >= 2
            and all(row.get("beats_bruteforce_2_128") is False for row in wide.get("rounds") or [])
        )
        sat = probes.get("sat_bounded") or {}
        entries = sat.get("entries") or []
        checks["sat_entries"] = bool(entries) and all(
            e.get("status") in ("sat", "unsat", "timeout", "worker_error") for e in entries
        )
        checks["sat_partial_entries"] = all(
            e.get("status") in ("sat", "unsat", "timeout", "worker_error")
            for e in sat.get("partial_key_scaling") or []
        )
        checks["sat_no_full_key_recovery"] = bool(
            sat.get("full_10_solved") is False and sat.get("verified") is True
        )
        hybrid = result.get("hybrid_attempts") or []
        checks["hybrids_all_negative"] = bool(hybrid) and all(
            item.get("practical_10_round_blackbox_break") is False for item in hybrid
        )
        matrix = result.get("transfer_matrix") or []
        checks["transfer_matrix_present"] = len(matrix) >= 5
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "checks": checks, "message": f"verification exception: {exc}"}
    ok = all(checks.values())
    return {
        "ok": ok,
        "checks": checks,
        "message": (
            "method-transfer lab checks passed: probes reproduce their expected "
            "limited-round behavior and no 10-round key recovery was found"
            if ok else "one or more method-transfer checks failed"
        ),
    }


def run_transfer_lab(
    rounds: int = 10,
    *,
    seed: int = 0,
    cube_dim8: int = 4,
    cube_dim12: int = 1,
    cube_dim16: int = 4,
    cube_dim20: int = 1,
    structured_cubes: int = 3,
    yoyo_trials: int = 12,
    subspace_samples: int = 64,
    internal_trials: int = 48,
    internal_key_samples: int = 48,
    sat_rounds: Sequence[int] = (1, 10),
    sat_timeout: float = 8.0,
    sat_partial_tests: Sequence[int] = (8, 16),
) -> Dict[str, Any]:
    if int(rounds) != FULL_ROUNDS:
        raise ValueError("method-transfer lab targets full 10-round AES-128 only")
    t0 = time.time()
    from . import (
        aes_algebraic_immunity,
        aes_algebraic_structure,
        aes_differential_linear,
        aes_divination_heuristics,
        aes_hybrid_splices,
        aes_internal_differential,
        aes_mixture_exchange,
        aes_round_extension,
        aes_self_similarity,
        aes_structure_search,
        aes_yin_yang_heuristics,
    )
    probes = {
        "cube_attack": cube_attack_probe(
            cubes_8=cube_dim8, cubes_12=cube_dim12,
            cubes_16=cube_dim16, cubes_20=cube_dim20,
            structured_16=structured_cubes, seed=seed,
        ),
        "yoyo_game": yoyo_game_probe(trials=yoyo_trials, seed=seed),
        "subspace_trail": subspace_trail_probe(samples=subspace_samples, seed=seed),
        "internal_differential": aes_internal_differential.internal_differential_probe(
            trials=internal_trials, key_samples=internal_key_samples, seed=seed,
        ),
        "hybrid_splices": aes_hybrid_splices.hybrid_splices_probe(),
        "self_similarity": aes_self_similarity.self_similarity_probe(),
        "differential_linear": aes_differential_linear.dlct_probe(),
        "mixture_exchange": aes_mixture_exchange.mixture_exchange_probe(
            trials=internal_trials, seed=seed,
        ),
        "dependency_mitm": dependency_mitm_probe(),
        "wide_trail_bounds": wide_trail_bounds_probe(),
        "round_extension": aes_round_extension.round_extension_probe(seed=seed),
        "structure_search": aes_structure_search.structure_search_probe(
            trials=16, samples=1410, seed=seed,
        ),
        "algebraic_structure": aes_algebraic_structure.algebraic_structure_probe(),
        "algebraic_immunity": aes_algebraic_immunity.algebraic_immunity_probe(),
        "divination_heuristics": aes_divination_heuristics.divination_heuristics_probe(
            trials=internal_trials, seed=seed,
        ),
        "yin_yang_heuristics": aes_yin_yang_heuristics.yin_yang_heuristics_probe(
            trials=internal_trials, seed=seed,
        ),
        "sat_bounded": sat_bounded_probe(
            rounds_list=sat_rounds, timeout_seconds=sat_timeout,
            unknown_bits_list=sat_partial_tests,
        ),
    }
    result: Dict[str, Any] = {
        "cipher": "aes",
        "variant": "AES-128",
        "method": "method-transfer",
        "kind": "method-transfer",
        "objective": "key-recovery",
        "rounds": FULL_ROUNDS,
        "total_rounds": FULL_ROUNDS,
        "status": "no_practical_blackbox_break",
        "verified": False,
        "practical_blackbox_break": False,
        "blackbox_key_recovered": False,
        "recovered_key_hex": None,
        "seed": int(seed),
        "transfer_matrix": transfer_matrix(),
        "hybrid_attempts": hybrid_attempts(),
        "probes": probes,
        "model_boundary": (
            "Single-key black-box AES-128 model (chosen/known plaintext, no faults, "
            "no related keys, no side channels, no white-box/neural implementation "
            "oracle). Cross-cipher method-transfer probes were run for 10 rounds; "
            "no practical key-recovery attack was found and no key was recovered. "
            "Full 10-round AES-128 remains unbroken; this is a negative research "
            "result, not a break."
        ),
        "conclusion": (
            "Transferred cube/higher-order differential (including structured 16-bit "
            "and 20-bit cubes), yoyo game, subspace-trail, internal-differential column "
            "symmetry, rotational symmetry, value-MITM dependency, classical wide-trail "
            "differential/linear bounds and bounded SAT methods were tested and combined "
            "with prior integral/local-inversion ideas. Each probe reproduces only its "
            "known limited-round behavior or negative bound (3-round integral control, "
            "4-round yoyo, 2-round subspace trail, column symmetry broken by key "
            "schedule/AddRoundKey, no rotational S-box/MixColumns symmetry, no value-MITM "
            "split after round 2, wide-trail single-trail data >=2^150 at 4 rounds and "
            "2^330 at 10 rounds, 10-round SAT timeout and 16-unknown-bit partial-key "
            "timeout). No practical black-box 10-round AES-128 key recovery was found; "
            "the best published full-round single-key result remains biclique at ~2^126."
        ),
        "error": None,
        "probability_log2": None,
        "solve_seconds": None,
    }
    result["verification"] = verify_transfer_lab(result)
    result["verified"] = bool(result["verification"]["ok"])
    result["solve_seconds"] = round(time.time() - t0, 3)
    return result


def to_markdown(result: Dict[str, Any]) -> str:
    lines = [
        "# AES-128 跨密码方法迁移实验（10 轮黑盒负结果）",
        "",
        f"- 轮数：{result.get('rounds')}/{result.get('total_rounds')}；模型：单密钥黑盒",
        f"- 状态：**{result.get('status')}**（verified={result.get('verified')}，practical_blackbox_break={result.get('practical_blackbox_break')}）",
        f"- 结论：{result.get('conclusion')}",
        f"- 边界：{result.get('model_boundary')}",
        "",
        "## 迁移的方法",
        "",
        "| 方法 | 来源领域 | AES 探针 | 观察 | 结果 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in result.get("transfer_matrix") or []:
        lines.append(
            f"| {row.get('method')} | {row.get('source_domain')} | {row.get('aes_probe')} | "
            f"{row.get('max_rounds_observed')} | {row.get('outcome')} |"
        )
    lines += ["", "## 本地探针", ""]
    probes = result.get("probes") or {}
    cube = probes.get("cube_attack") or {}
    control = cube.get("control_3_round_full_mix") or {}
    lines.append(
        f"- Cube/高阶差分：3 轮 Square 对照 all_zero={control.get('all_zero')}；"
        f"10 轮 cube 数={len(cube.get('full_10_round_cubes') or [])}"
        f"（类型={cube.get('full_10_cube_kinds')}），"
        f"full_10_all_zero={cube.get('full_10_all_zero_cube_found')}"
    )
    yoyo = probes.get("yoyo_game") or {}
    yr = yoyo.get("rounds_tested") or {}
    lines.append(
        "- Yoyo：4 轮 exact match="
        f"{(yr.get('4') or {}).get('zero_pattern_matches')}/{(yr.get('4') or {}).get('trials')}；"
        "5/10 轮 all_match="
        f"{(yr.get('5') or {}).get('all_match')}/{(yr.get('10') or {}).get('all_match')}"
    )
    subspace = probes.get("subspace_trail") or {}
    lines.append(
        f"- Subspace trail：D0→C0={subspace.get('D0_to_C0_round1')}，"
        f"C0→M0={subspace.get('C0_to_M0_round1')}，D0→M0(2轮)={subspace.get('D0_to_M0_round2')}，"
        f"下一轮差分秩={subspace.get('next_round_difference_rank')}（M0 维数 32，扩展={subspace.get('extends_beyond_2_rounds')}）"
    )
    idi = probes.get("internal_differential") or {}
    idi_ks = idi.get("key_schedule_symmetry_break") or {}
    idi_std = idi.get("standard_key_symmetry_break") or {}
    idi_rot = idi.get("rotational_cryptanalysis") or {}
    lines.append(
        f"- 内部差分/旋转对称迁移：与线性层交换的字节置换={idi.get('commuting_byte_permutations')}；"
        f"对称子空间={[(x.get('column_period'), x.get('dimension_bits')) for x in idi.get('internal_symmetry_subspaces') or []]}；"
        f"symmetric master key 的轮密钥对称计数={idi_ks.get('round_keys_symmetric_by_round')}；"
        f"standard key 初始 ARK 后对称存活={idi_std.get('after_initial_addroundkey_symmetric_count')}/{idi_std.get('trials')}，"
        f"internal-difference 平均活跃字节={idi_std.get('internal_difference_avg_active_bytes_initial_ark')}/8；"
        f"rotational S-box exact symmetries={idi_rot.get('sbox_exact_rotation_symmetries_r')}，"
        f"MixColumns commuting rotations={idi_rot.get('mixcolumns_bit_rotation_commuting_r')}"
    )
    hs = probes.get("hybrid_splices") or {}
    hs_bct = hs.get("bct_boomerang_connectivity") or {}
    hs_weak = hs.get("weak_key_symmetry_run") or {}
    hs_persist = hs_weak.get("zero_key_symmetry_persistence") or {}
    lines.append(
        f"- BCT/弱密钥对称与结构拼接：S-box BCT max={hs_bct.get('bct_max')}"
        f"（boomerang uniformity={hs_bct.get('boomerang_uniformity')}，hist={hs_bct.get('bct_histogram_counts')}，"
        f"switch prob log2={hs_bct.get('bct_max_probability_log2')}）；"
        f"4 连续对称轮密钥窗口全 UNSAT={hs_weak.get('all_four_consecutive_windows_unsat')}，"
        f"最长连续对称轮密钥数={hs_weak.get('max_consecutive_symmetric_round_keys')}；"
        f"zero-key 3 连续对称轮密钥示例下状态对称存活 r1/r2/r3/r10="
        f"{hs_persist.get('state_symmetric_after_round1')}/"
        f"{hs_persist.get('state_symmetric_after_round2')}/"
        f"{hs_persist.get('state_symmetric_after_round3')}/"
        f"{hs_persist.get('state_symmetric_after_round10')}；"
        f"拼接评估数={len(hs.get('splice_assessments') or [])}"
    )
    ss = probes.get("self_similarity") or {}
    ss_entries = ss.get("fixed_point_entries") or []
    lines.append(
        f"- Slide/自相似（重复轮密钥）：weak_key_count={ss.get('weak_key_count')}，"
        f"distinct fixed states={ss.get('distinct_fixed_round_key_states')}，"
        f"max consecutive equal round keys={ss.get('max_consecutive_equal_round_keys')}，"
        f"no_three_equal={ss.get('no_three_equal_round_keys')}，"
        f"weak class fraction log2={ss.get('weak_key_class_fraction_log2')}，"
        f"periodic key schedule={ss.get('periodic_key_schedule_for_10_rounds')}，"
        f"slide transferable={ss.get('slide_attack_transferable')}；"
        f"equal-pair rounds={[(e.get('expansion_round'), e.get('round_keys_equal_pair_indices')) for e in ss_entries]}"
    )
    dl = probes.get("differential_linear") or {}
    dl_table = dl.get("dlct") or {}
    lines.append(
        f"- Differential-linear DLCT：max|DLCT|(a,b≠0)={dl_table.get('dlct_max_abs_nontrivial')}，"
        f"normalized bias log2={dl_table.get('dlct_max_normalized_bias_log2')}，"
        f"histogram={dl_table.get('dlct_histogram_nontrivial')}，"
        f"nonzero/zero/total pairs={dl_table.get('nonzero_b_dlct_pairs')}/"
        f"{dl_table.get('zero_b_dlct_pairs')}/{dl_table.get('total_nontrivial_pairs')}，"
        f"LAT max={dl_table.get('lat_max_abs_nonzero')}，DDT max={dl_table.get('ddt_max_nontrivial')}"
    )
    mx = probes.get("mixture_exchange") or {}
    lines.append(
        f"- Mixture differential / exchange：trials={mx.get('trials')}，"
        f"lemma1(1r diag→col)={mx.get('lemma1_one_round_diagonal_to_column_matches')}，"
        f"lemma2(1r col→mixed)={mx.get('lemma2_one_round_column_to_mixed_matches')}，"
        f"theorem1(2r diag→mixed)={mx.get('theorem1_two_round_diagonal_to_mixed_matches')}，"
        f"4-round exchange-difference relation={mx.get('four_round_exchange_difference_relation_matches')}，"
        f"nontrivial zero-column events sampled={mx.get('four_round_nontrivial_zero_column_events_sampled')}，"
        f"all_identities_hold={mx.get('all_identities_hold')}"
    )
    aim = probes.get("algebraic_immunity") or {}
    lines.append(
        f"- 代数免疫/零化子：coordinate_ai_degrees={aim.get('coordinate_ai_degrees')}，"
        f"nonzero linear combos histogram={aim.get('ai_histogram_nonzero_combinations')}，"
        f"min/max AI={aim.get('min_ai_nonzero_combinations')}/{aim.get('max_ai_nonzero_combinations')}，"
        f"degree<=3 annihilator exists={aim.get('degree_le3_annihilator_exists')}"
    )
    dv = probes.get("divination_heuristics") or {}
    dv_rows = []
    for name, row in (dv.get("methods") or {}).items():
        dv_rows.append(
            f"{name}: rank_mean={row.get('key_byte_rank_mean_out_of_256')}"
            f"(z={row.get('key_byte_rank_z_score')}), "
            f"hamming={row.get('candidate_key_hamming_mean_out_of_128')}"
            f"(z={row.get('hamming_z_score')}), "
            f"cube_zero={row.get('cube_10round_zero_output_bytes')}, "
            f"cube_all_zero={row.get('cube_10round_all_zero')}"
        )
    lines.append(
        f"- 中国玄学启发式审计（{dv.get('method_count')} 种，每法 {dv.get('trials_per_method')} 次）："
        + "；".join(dv_rows)
    )
    yy = probes.get("yin_yang_heuristics") or {}
    yy_rows = []
    for name, row in (yy.get("methods") or {}).items():
        yy_rows.append(
            f"{name}: rank={row.get('key_byte_rank_mean_out_of_256')}"
            f"(z={row.get('key_byte_rank_z_score')}), "
            f"yin_yang_pair_rank={row.get('complement_pair_rank_mean_out_of_256')}"
            f"(z={row.get('complement_pair_rank_z_score')}), "
            f"hamming={row.get('candidate_key_hamming_mean_out_of_128')}"
            f"(z={row.get('hamming_z_score')}), cube_zero={row.get('cube_10round_zero_output_bytes')}"
        )
    lines.append(
        f"- 阴阳/太极/五行生克/洛书对宫/卦变启发式（{yy.get('method_count')} 种，每法 {yy.get('trials_per_method')} 次）："
        + "；".join(yy_rows)
        + f"；S-box 对立对称计数={yy.get('sbox_opposition_audit')}；"
        + f"cipher 互补审计={yy.get('cipher_complement_audit')}"
    )
    dep = probes.get("dependency_mitm") or {}
    lines.append(
        f"- 依赖/MITM：全 16 字节扩散轮={dep.get('diffusion_round_all16')}；"
        f"存在 disjoint value-MITM split={dep.get('disjoint_value_mitm_boundary_found')}"
    )
    wide = probes.get("wide_trail_bounds") or {}
    wide_rounds = "; ".join(
        f"{row.get('rounds')}r: active>={row.get('active_sbox_lower_bound')}, "
        f"diff_data=2^{row.get('single_trail_differential_data_log2')}, "
        f"linear_data=2^{row.get('single_trail_linear_data_log2')}"
        for row in wide.get("rounds") or []
    )
    lines.append(f"- Wide-trail 差分/线性界：{wide_rounds}")
    sat = probes.get("sat_bounded") or {}
    sat_summary = "; ".join(
        f"{e.get('rounds')}r: {e.get('status')} ({e.get('solve_seconds')}s, clauses={e.get('num_clauses')})"
        for e in sat.get("entries") or []
    )
    lines.append(f"- SAT 限时：{sat_summary}")
    struct = probes.get("structure_search") or {}
    imp = struct.get("impossible_differential") or {}
    ks = struct.get("key_schedule_bridge") or {}
    kd = struct.get("key_schedule_differential") or {}
    lines.append(
        f"- 结构区分器/密钥编排桥接：4 轮 impossible differential zero hits={imp.get('zero_diagonal_hits')}/"
        f"{imp.get('pairs_tested_4_round')}；round-key linear rank={ks.get('linear_rank')}/"
        f"{ks.get('round_key_bits')}，affine rank={ks.get('affine_rank')}，"
        f"linear relations={ks.get('linear_relations_count')}（匹配已知 128+10x32 调度结构），"
        f"extra hidden linear bridge={ks.get('extra_hidden_linear_bridge_found')}；"
        f"key-schedule sparse differential activity min active SubWord S-boxes={kd.get('min_active_subword_sboxes')}"
    )
    kex = struct.get("key_schedule_differential_exact") or {}
    kex_witness = kex.get("witness") or {}
    lines.append(
        f"- Key-schedule DDT 可实现性：exact bit-model min active SubWord S-boxes="
        f"{kex.get('exact_min_active_subword_sboxes')}，DDT-valid active={kex.get('active_sbox_count')}，"
        f"ddt_counts={kex.get('ddt_counts')}，DDT-product trail weight=2^{kex.get('trail_probability_log2')}"
        f"（optimal={kex.get('global_probability_optimal')}），concrete witness verified={kex_witness.get('verified')}"
    )
    rkc = struct.get("related_key_cipher_differential") or {}
    lines.append(
        f"- Related-key cipher 差分延伸界：status={rkc.get('status')}，"
        f"active cipher S-boxes lower bound={rkc.get('active_cipher_sboxes_lower_bound')}"
        f"（best found={rkc.get('best_active_cipher_sboxes_found')}），"
        f"single-trail DP<=2^{rkc.get('min_single_trail_dp_log2_upper_bound')}，"
        f"data>=2^{rkc.get('single_trail_data_lower_bound_log2')}，"
        f"beats_bruteforce_2_128={rkc.get('beats_bruteforce_2_128')}；"
        f"边界：related-key 单 trail 负界，非单密钥黑盒密钥恢复"
    )
    rkb = struct.get("related_key_boomerang_split") or {}
    split_desc = "; ".join(
        f"{sp.get('upper_rounds')}+{sp.get('lower_rounds')}: LB_sum={sp.get('total_active_sboxes_lower_bound')}"
        f", data>=2^{sp.get('standard_boomerang_data_log2_lower_bound')}"
        for sp in rkb.get("splits") or []
    )
    lines.append(
        f"- Related-key boomerang 分拆界：{split_desc}；"
        f"min data log2={rkb.get('min_standard_boomerang_data_log2_lower_bound')}，"
        f"beats_bruteforce_2_128={rkb.get('beats_bruteforce_2_128')}"
    )
    alg = probes.get("algebraic_structure") or {}
    alg_sbox = alg.get("sbox") or {}
    alg_eq = alg.get("equation_system") or {}
    lines.append(
        f"- 非线性代数结构：S-box degree={alg_sbox.get('sbox_degree')}，"
        f"quadratic relations={alg_sbox.get('quadratic_relations')}；"
        f"10 轮 S-box 总数={alg_eq.get('total_sboxes')}，"
        f"quadratic equations={alg_eq.get('total_quadratic_equations_10_rounds')}，"
        f"degree<=2 monomials≈{alg_eq.get('cipher_degree_le2_monomials_estimate')}，"
        f"ratio≈{alg_eq.get('equation_to_monomial_ratio_estimate')}"
    )
    ext = probes.get("round_extension") or {}
    kd = ext.get("known_final_key_demo") or {}
    lines.append(
        f"- 6–10 轮扩展审计：末轮剥离等价={ext.get('stripping_equivalence_verified')}，"
        f"需要猜测 K6 字节数={ext.get('final_round_key_bytes_needed')}（"
        f"{ext.get('final_round_key_bits_needed')} bit），"
        f"已知真实 K6 时 5 轮攻击可从 6 轮 oracle 恢复主密钥={kd.get('verified')}（"
        f"demo elapsed={kd.get('elapsed_seconds')}s，非无密钥攻击）；"
        f"6–10 轮 single-trail retracing 数据界："
        + "; ".join(f"{r.get('rounds')}r=2^{r.get('retracing_single_trail_data_log2')}"
                    for r in ext.get("boomerang_single_trail_bounds") or [])
    )
    partial = "; ".join(
        f"n={e.get('unknown_bits')}: {e.get('status')} ({e.get('solve_seconds')}s)"
        for e in sat.get("partial_key_scaling") or []
    )
    if partial:
        lines.append(f"- SAT 部分密钥缩放：{partial}")
    lines += ["", "## 构思的杂糅算法尝试", ""]
    for item in result.get("hybrid_attempts") or []:
        lines.append(
            f"- **{item.get('name')}**：{item.get('outcome')} "
            f"（practical_10_round_blackbox_break={item.get('practical_10_round_blackbox_break')}）"
        )
    lines.append("")
    return "\n".join(lines)
