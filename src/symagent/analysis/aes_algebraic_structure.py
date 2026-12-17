"""Algebraic structure probes for AES S-box and key-schedule/cipher equations.

This module explores the nonlinear side of the key-schedule bridge question
(complementing the linear/affine rank scan in ``aes_structure_search.py``):

* Computes the algebraic degree of the AES S-box and the exact dimension of
  quadratic relations in the 16 input/output coordinate bits by GF(2)
  linear algebra over all 256 S-box graph points.
* Counts the resulting quadratic equation system size for the full AES-128
  key schedule (40 SubWord S-boxes) and a 10-round single-pair encryption
  (160 S-boxes): 200 S-boxes x 39 quadratic relations = 7800 quadratic
  equations.  It also reports the degree<=2 linearization monomial counts for
  the 448-dimensional key-schedule basis and a conservative 1600-bit cipher
  variable estimate, showing the system is far below the overdefined regime
  needed by simple XL/linearization attacks.

This is a structural algebraic audit, not a key-recovery attack and not a
10-round black-box break.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Sequence, Tuple

from ..ciphers import aes

SBOX = aes.SBOX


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


def _anf_degree(truth_table: Sequence[int], n: int = 8) -> int:
    """Algebraic degree of a Boolean function on n bits via Möbius transform."""
    coeffs = list(truth_table)
    for bit in range(n):
        step = 1 << bit
        for mask in range(1 << n):
            if mask & step:
                coeffs[mask] ^= coeffs[mask ^ step]
    degree = 0
    for mask, value in enumerate(coeffs):
        if value:
            degree = max(degree, mask.bit_count())
    return degree


def sbox_algebraic_probe() -> Dict[str, Any]:
    t0 = time.time()
    # Algebraic degree of all 8 coordinate functions (over 8 input bits).
    degrees = []
    for out_bit in range(8):
        truth = [(SBOX[x] >> out_bit) & 1 for x in range(256)]
        degrees.append(_anf_degree(truth, 8))
    # GF(2) rank of linear/affine monomials over the 16 input+output bits.
    input_mons = [()] + [(i,) for i in range(16)]
    quad_mons = [()] + [(i,) for i in range(16)] + [
        (i, j) for i in range(16) for j in range(i + 1, 16)
    ]

    def build_rows(mons: Sequence[Tuple[int, ...]]) -> List[int]:
        rows: List[int] = []
        for x in range(256):
            y = SBOX[x]
            bits = [(x >> i) & 1 for i in range(8)] + [(y >> i) & 1 for i in range(8)]
            vec = 0
            for k, mon in enumerate(mons):
                val = 1
                for idx in mon:
                    val &= bits[idx]
                if val:
                    vec |= 1 << k
            rows.append(vec)
        return rows

    linear_rows = build_rows(input_mons)
    linear_rank = _gf2_rank(linear_rows)
    linear_relations = len(input_mons) - linear_rank
    quad_rows = build_rows(quad_mons)
    quad_rank = _gf2_rank(quad_rows)
    quad_relations = len(quad_mons) - quad_rank
    verified = bool(
        all(d == 7 for d in degrees)
        and linear_relations == 0
        and len(quad_mons) == 137
        and quad_rank == 98
        and quad_relations == 39
    )
    return {
        "probe": "aes_sbox_algebraic_structure",
        "sbox_coordinate_degrees": degrees,
        "sbox_degree": max(degrees),
        "linear_monomial_count": len(input_mons),
        "linear_rank": linear_rank,
        "linear_relations": linear_relations,
        "quadratic_monomial_count": len(quad_mons),
        "quadratic_rank": quad_rank,
        "quadratic_relations": quad_relations,
        "verified": verified,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Exact AES S-box algebraic structure: affine degree 7 and 39 quadratic "
            "relations in the 16 input/output coordinate bits (137 monomials, rank 98); "
            "no linear relations. Structural only, not key recovery."
        ),
    }


def _degree_le2_monomials(n: int) -> int:
    return 1 + n + n * (n + 1) // 2


def aes_equation_system_probe() -> Dict[str, Any]:
    sbox = sbox_algebraic_probe()
    quad_per_sbox = int(sbox["quadratic_relations"])
    key_schedule_sboxes = 10 * 4
    encryption_sboxes_10_rounds = 10 * 16
    total_sboxes = key_schedule_sboxes + encryption_sboxes_10_rounds
    total_quad_eqs = total_sboxes * quad_per_sbox
    key_schedule_linear_basis = 128 + 10 * 32  # K0 + 10 SubWord temp words
    key_schedule_quad_eqs = key_schedule_sboxes * quad_per_sbox
    ks_monomials = _degree_le2_monomials(key_schedule_linear_basis)
    # Conservative cipher variable estimate for one plaintext/ciphertext pair:
    # 128 key bits + 10*32 schedule temp bits + ~9*128 intermediate state bits
    # (states after rounds 1..9; initial/final states fixed/eliminated linearly).
    cipher_variable_estimate = 128 + 10 * 32 + 9 * 128
    cipher_monomials = _degree_le2_monomials(cipher_variable_estimate)
    verified = bool(
        quad_per_sbox == 39
        and key_schedule_sboxes == 40
        and encryption_sboxes_10_rounds == 160
        and total_sboxes == 200
        and total_quad_eqs == 7800
    )
    return {
        "probe": "aes_algebraic_equation_count_audit",
        "sbox_quadratic_relations": quad_per_sbox,
        "sbox_degree": sbox["sbox_degree"],
        "key_schedule_sboxes": key_schedule_sboxes,
        "encryption_sboxes_10_rounds": encryption_sboxes_10_rounds,
        "total_sboxes": total_sboxes,
        "total_quadratic_equations_10_rounds": total_quad_eqs,
        "key_schedule_linear_basis_bits": key_schedule_linear_basis,
        "key_schedule_quadratic_equations": key_schedule_quad_eqs,
        "key_schedule_degree_le2_monomials": ks_monomials,
        "cipher_variable_estimate": cipher_variable_estimate,
        "cipher_degree_le2_monomials_estimate": cipher_monomials,
        "equation_to_monomial_ratio_estimate": round(total_quad_eqs / cipher_monomials, 6),
        "verified": verified,
        "boundary": (
            "Algebraic equation-count audit: 39 quadratic S-box relations x 200 S-boxes "
            "gives ~7800 quadratic equations for full 10-round key-schedule+cipher, while "
            "a conservative degree<=2 linearization has ~1,282,000 monomials (ratio ~0.006); "
            "simple XL/linearization is far from overdefined. Key schedule alone has 1560 "
            "quadratic equations on a 448-bit linear basis but still 2^128 keys. "
            "Structural audit only, not a key-recovery attack or 10-round break."
        ),
    }


def algebraic_structure_probe() -> Dict[str, Any]:
    t0 = time.time()
    sbox = sbox_algebraic_probe()
    equations = aes_equation_system_probe()
    verified = bool(sbox.get("verified") and equations.get("verified"))
    return {
        "probe": "algebraic_structure_and_key_schedule_equations",
        "sbox": sbox,
        "equation_system": equations,
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Nonlinear algebraic structure audit: AES S-box degree 7 and 39 quadratic "
            "relations; full key-schedule+cipher quadratic system far below the "
            "overdefined threshold for simple XL/linearization; no 10-round black-box "
            "key recovery."
        ),
    }
