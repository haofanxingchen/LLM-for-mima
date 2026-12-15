"""Ascon permutation differential search via the generic SPN model.

Ascon's 320-bit state is five 64-bit lanes.  The 5-bit S-box acts on the five
lanes at the same bit position, and the linear layer mixes rotations of each
lane.  We expose that structure to the generic S-then-L model with explicit
bit groups and a GF(2)-linear function.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .spn import (
    SpnSpec,
    search as spn_search,
    search_linear as spn_search_linear,
    verify_linear_trail as spn_verify_linear,
    verify_trail as spn_verify,
)

MASK64 = (1 << 64) - 1


def _rotr(value: int, amount: int) -> int:
    return ((value >> amount) | (value << (64 - amount))) & MASK64


def _sbox5(value: int) -> int:
    x0 = value & 1
    x1 = (value >> 1) & 1
    x2 = (value >> 2) & 1
    x3 = (value >> 3) & 1
    x4 = (value >> 4) & 1
    x0 ^= x4
    x4 ^= x3
    x2 ^= x1
    t0 = ((~x0) & 1) & x1
    t1 = ((~x1) & 1) & x2
    t2 = ((~x2) & 1) & x3
    t3 = ((~x3) & 1) & x4
    t4 = ((~x4) & 1) & x0
    x0 ^= t1
    x1 ^= t2
    x2 ^= t3
    x3 ^= t4
    x4 ^= t0
    x1 ^= x0
    x0 ^= x4
    x3 ^= x2
    x2 ^= 1
    return x0 | (x1 << 1) | (x2 << 2) | (x3 << 3) | (x4 << 4)


SBOX = tuple(_sbox5(x) for x in range(32))


def linear(value: int) -> int:
    x0 = value & MASK64
    x1 = (value >> 64) & MASK64
    x2 = (value >> 128) & MASK64
    x3 = (value >> 192) & MASK64
    x4 = (value >> 256) & MASK64
    x0 ^= _rotr(x0, 19) ^ _rotr(x0, 28)
    x1 ^= _rotr(x1, 61) ^ _rotr(x1, 39)
    x2 ^= _rotr(x2, 1) ^ _rotr(x2, 6)
    x3 ^= _rotr(x3, 10) ^ _rotr(x3, 17)
    x4 ^= _rotr(x4, 7) ^ _rotr(x4, 41)
    return (x0 & MASK64) | ((x1 & MASK64) << 64) | ((x2 & MASK64) << 128) \
        | ((x3 & MASK64) << 192) | ((x4 & MASK64) << 256)


GROUPS = tuple((j, 64 + j, 128 + j, 192 + j, 256 + j) for j in range(64))

SPEC = SpnSpec(
    name="Ascon",
    block_bits=320,
    sbox=SBOX,
    sbox_bits=5,
    linear_fn=linear,
    groups=GROUPS,
)


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           workers: int = 8, verbose: int = 0,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None):
    result = spn_search(
        SPEC, rounds, objective=objective, timeout=timeout,
        workers=workers, verbose=verbose, input_diff=input_diff, output_diff=output_diff,
    )
    result.verification = verify_trail(result.trail, rounds)
    result.verified = bool(result.verification.get("ok"))
    return result


def verify_trail(trail: List[Dict[str, Any]], rounds: Optional[int] = None) -> Dict[str, Any]:
    return spn_verify(SPEC, trail, rounds)


def search_linear(rounds: int, objective: str = "weight", timeout: float = 60.0,
                  workers: int = 8, verbose: int = 0,
                  input_mask: Optional[int] = None,
                  output_mask: Optional[int] = None):
    result = spn_search_linear(
        SPEC, rounds, objective=objective, timeout=timeout,
        workers=workers, verbose=verbose,
        input_mask=input_mask, output_mask=output_mask,
    )
    result.verification = verify_linear_trail(result.trail, rounds)
    result.verified = bool(result.verification.get("ok"))
    return result


def verify_linear_trail(trail: List[Dict[str, Any]], rounds: Optional[int] = None) -> Dict[str, Any]:
    return spn_verify_linear(SPEC, trail, rounds)


def as_dict(result) -> Dict[str, Any]:
    data = result.as_dict()
    data["cipher"] = "ascon"
    data.setdefault("model_boundary", "first N of 12 Ascon permutation rounds")
    return data
