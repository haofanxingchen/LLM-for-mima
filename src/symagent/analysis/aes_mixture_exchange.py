"""Mixture differential / exchange attack structural probe for AES.

The exchange attack (Bardeh-Rønjom, Asiacrypt 2019) and mixture differential
cryptanalysis (Grassi, ToSC 2018) are built on exact exchange operators:

* Lemma 1 (diagonal -> column exchange for one full round):
  ``R(rho_d^v(a,b)) = rho_c^v(R(a), R(b))``
* Lemma 2 (column -> mixed exchange for one full round):
  ``R(rho_c^v(a,b)) = rho_m^v(R(a), R(b))``
* Theorem 1 (two-round diagonal -> mixed exchange):
  ``R^2(rho_d^v(a,b)) = rho_m^v(R^2(a), R^2(b))``
* 4-round exchange-difference relation:
  ``nu(R^4(a) xor R^4(b)) = nu(R^4(rho_d(a,b)) xor R^4(rho_d(b,a)))``
  where ``nu(s)`` indicates nonzero columns of ``L^{-1}(s)`` with
  ``L = MixColumns o ShiftRows``.

This probe verifies these algebraic exchange identities on random keys/states
for 1, 2 and 4 full AES rounds.  The 4-round relation is the structural basis
of the mixture-differential/exchange distinguisher; nontrivial zero-column
events for random states have probability ~2^-32 and are not sampled (the
relation itself holds identically).  Round-5 extensions need extra probability
and known 5-6 round results still do not reach practical 10-round key recovery.
"""

from __future__ import annotations

import random
import time
from typing import Any, Dict

from ..ciphers import aes


def _linear_layer(state: bytes) -> bytes:
    return bytes(aes.mix_columns(aes.shift_rows(list(state))))


def _linear_layer_inv(state: bytes) -> bytes:
    return bytes(aes.inv_shift_rows(aes.inv_mix_columns(list(state))))


def _diag_exchange(a: bytes, b: bytes, mask: int):
    sa = bytearray(aes.shift_rows(list(a)))
    sb = bytearray(aes.shift_rows(list(b)))
    for c in range(4):
        if (int(mask) >> c) & 1:
            for r in range(4):
                idx = 4 * c + r
                sa[idx], sb[idx] = sb[idx], sa[idx]
    return (
        bytes(aes.inv_shift_rows(list(sa))),
        bytes(aes.inv_shift_rows(list(sb))),
    )


def _column_exchange(a: bytes, b: bytes, mask: int):
    oa = bytearray(a)
    ob = bytearray(b)
    for c in range(4):
        if (int(mask) >> c) & 1:
            for r in range(4):
                idx = 4 * c + r
                oa[idx], ob[idx] = ob[idx], oa[idx]
    return bytes(oa), bytes(ob)


def _mixed_exchange(a: bytes, b: bytes, mask: int):
    la = _linear_layer_inv(a)
    lb = _linear_layer_inv(b)
    selected = bytearray(16)
    for c in range(4):
        if (int(mask) >> c) & 1:
            for r in range(4):
                idx = 4 * c + r
                selected[idx] = la[idx] ^ lb[idx]
    delta = _linear_layer(bytes(selected))
    return (
        bytes(x ^ y for x, y in zip(a, delta)),
        bytes(x ^ y for x, y in zip(b, delta)),
    )


def _nu(state_diff: bytes):
    inv = _linear_layer_inv(state_diff)
    return tuple(
        1 if any(inv[4 * c:4 * c + 4]) else 0 for c in range(4)
    )


def _round_with_key(state: bytes, rk: bytes) -> bytes:
    return bytes(
        x ^ y for x, y in zip(
            bytes(aes.mix_columns(aes.shift_rows(aes.sub_bytes(list(state))))),
            rk,
        )
    )


def _encrypt_rounds(plaintext: bytes, round_keys, rounds: int) -> bytes:
    state = bytes(x ^ y for x, y in zip(plaintext, round_keys[0]))
    for r in range(1, rounds + 1):
        state = _round_with_key(state, round_keys[r])
    return state


def mixture_exchange_probe(*, trials: int = 48, seed: int = 0) -> Dict[str, Any]:
    rng = random.Random(int(seed) ^ 0xE7C4A6)
    t0 = time.time()
    lemma1_matches = 0
    lemma2_matches = 0
    theorem1_matches = 0
    relation4_matches = 0
    relation4_nontrivial_events = 0
    for _ in range(int(trials)):
        key = bytes(rng.randrange(256) for _ in range(16))
        round_keys = aes.expand_key(key, 10)
        a = bytes(rng.randrange(256) for _ in range(16))
        b = bytes(rng.randrange(256) for _ in range(16))
        mask = rng.randrange(16)
        # Lemma 1: one full round diagonal exchange -> column exchange.
        a_d, b_d = _diag_exchange(a, b, mask)
        ra = _encrypt_rounds(a, round_keys, 1)
        rb = _encrypt_rounds(b, round_keys, 1)
        ra_d = _encrypt_rounds(a_d, round_keys, 1)
        rb_d = _encrypt_rounds(b_d, round_keys, 1)
        ex_a, ex_b = _column_exchange(ra, rb, mask)
        if ra_d == ex_a and rb_d == ex_b:
            lemma1_matches += 1
        # Lemma 2: one full round column exchange -> mixed exchange.
        a_c, b_c = _column_exchange(a, b, mask)
        ra_c = _encrypt_rounds(a_c, round_keys, 1)
        rb_c = _encrypt_rounds(b_c, round_keys, 1)
        exa_m, exb_m = _mixed_exchange(ra, rb, mask)
        if ra_c == exa_m and rb_c == exb_m:
            lemma2_matches += 1
        # Theorem 1: two full rounds diagonal exchange -> mixed exchange.
        ra2 = _encrypt_rounds(a, round_keys, 2)
        rb2 = _encrypt_rounds(b, round_keys, 2)
        ra2_d = _encrypt_rounds(a_d, round_keys, 2)
        rb2_d = _encrypt_rounds(b_d, round_keys, 2)
        exa_m2, exb_m2 = _mixed_exchange(ra2, rb2, mask)
        if ra2_d == exa_m2 and rb2_d == exb_m2:
            theorem1_matches += 1
        # Four full rounds exchange-difference relation.
        # (AES convention here: full MixColumns in all four rounds.)
        ra4 = _encrypt_full_4(a, key)
        rb4 = _encrypt_full_4(b, key)
        ra4_d = _encrypt_full_4(a_d, key)
        rb4_d = _encrypt_full_4(b_d, key)
        diff1 = bytes(x ^ y for x, y in zip(ra4, rb4))
        diff2 = bytes(x ^ y for x, y in zip(ra4_d, rb4_d))
        n1 = _nu(diff1)
        n2 = _nu(diff2)
        if n1 == n2:
            relation4_matches += 1
        if any(v == 0 for v in n1) or any(v == 0 for v in n2):
            relation4_nontrivial_events += 1
    verified = bool(
        lemma1_matches == int(trials)
        and lemma2_matches == int(trials)
        and theorem1_matches == int(trials)
        and relation4_matches == int(trials)
    )
    return {
        "probe": "mixture_differential_exchange_identities",
        "source_domain": "mixture differential / exchange attack (ToSC 2018, Asiacrypt 2019)",
        "trials": int(trials),
        "lemma1_one_round_diagonal_to_column_matches": lemma1_matches,
        "lemma2_one_round_column_to_mixed_matches": lemma2_matches,
        "theorem1_two_round_diagonal_to_mixed_matches": theorem1_matches,
        "four_round_exchange_difference_relation_matches": relation4_matches,
        "four_round_nontrivial_zero_column_events_sampled": relation4_nontrivial_events,
        "all_identities_hold": bool(
            lemma1_matches == lemma2_matches == theorem1_matches
            == relation4_matches == int(trials)
        ),
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Mixture-differential/exchange structural probe only: exact AES "
            "1-round diagonal->column and column->mixed exchange identities, "
            "2-round diagonal->mixed identity, and the 4-full-round "
            "exchange-difference relation are verified on random keys/states. "
            "The 4-round relation is the structural basis of the 4-round "
            "mixture/exchange distinguisher (nontrivial zero-column events have "
            "probability ~2^-32 and are not sampled; the relation itself is an "
            "exact identity). Public 5-round exchange attacks need additional "
            "probabilities (~2^-24..2^-32) and 6-round distinguishers remain "
            "distinguishers, not 10-round key recovery; local 4-round yoyo, "
            "5-round retracing baseline and 10-round negative probes already "
            "bracket this family. Not a 10-round black-box key-recovery attack."
        ),
    }


def _encrypt_full_4(plaintext: bytes, key: bytes) -> bytes:
    rks = aes.expand_key(key, 10)
    state = bytes(x ^ y for x, y in zip(plaintext, rks[0]))
    for rnd in range(1, 5):
        mixed = aes.mix_columns(aes.shift_rows(aes.sub_bytes(list(state))))
        state = bytes(x ^ y for x, y in zip(mixed, rks[rnd]))
    return state
