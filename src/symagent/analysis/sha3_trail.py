"""SHA-3 / Keccak-f[1600] differential model.

chi is a 5-bit S-box applied to every row/bit position; theta, rho and pi are
GF(2)-linear, and iota cancels in XOR differences.  The generic S-box-then-
linear CP-SAT engine is instantiated with 320 five-bit S-boxes per round.
A full 24-round search is deliberately out of scope (the model boundary is
``rounds``); one round already takes a few minutes.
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
BITS = 1600
ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rol(value: int, amount: int) -> int:
    amount %= 64
    if amount == 0:
        return value & MASK64
    return ((value << amount) | (value >> (64 - amount))) & MASK64


def _lane(state: int, x: int, y: int) -> int:
    return (state >> (64 * (x + 5 * y))) & MASK64


def linear(value: int) -> int:
    """theta, rho and pi (iota is a constant and cancels)."""
    lanes = [_lane(value, x, y) for y in range(5) for x in range(5)]
    c = [
        lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20]
        for x in range(5)
    ]
    d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
    out_lanes = [0] * 25
    for y in range(5):
        for x in range(5):
            out_lanes[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(
                lanes[x + 5 * y] ^ d[x], ROTATIONS[x][y]
            )
    out = 0
    for i, lane_value in enumerate(out_lanes):
        out |= lane_value << (64 * i)
    return out


def _sbox5(value: int) -> int:
    bits = [(value >> i) & 1 for i in range(5)]
    out = [
        bits[i] ^ ((1 - bits[(i + 1) % 5]) & bits[(i + 2) % 5])
        for i in range(5)
    ]
    return sum(bit << i for i, bit in enumerate(out))


SBOX = tuple(_sbox5(value) for value in range(32))
GROUPS = tuple(
    tuple(64 * (x + 5 * y) + z for x in range(5))
    for y in range(5)
    for z in range(64)
)
SPEC = SpnSpec(
    name="sha3",
    block_bits=BITS,
    sbox=SBOX,
    sbox_bits=5,
    linear_fn=linear,
    groups=GROUPS,
)


def search(rounds: int = 1, objective: str = "weight", timeout: float = 300.0,
           workers: int = 8, verbose: int = 0,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None):
    if rounds < 1 or rounds > 24:
        raise ValueError("SHA-3 rounds must be in 1..24")
    result = spn_search(
        SPEC, rounds, objective=objective, timeout=timeout,
        workers=workers, verbose=verbose, input_diff=input_diff,
        output_diff=output_diff,
    )
    result.verification = verify_trail(result.trail, rounds)
    result.verified = bool(result.verification.get("ok"))
    return result


def search_linear(rounds: int = 1, objective: str = "weight", timeout: float = 300.0,
                  workers: int = 8, verbose: int = 0,
                  input_mask: Optional[int] = None,
                  output_mask: Optional[int] = None):
    if rounds < 1 or rounds > 24:
        raise ValueError("SHA-3 rounds must be in 1..24")
    result = spn_search_linear(
        SPEC, rounds, objective=objective, timeout=timeout,
        workers=workers, verbose=verbose,
        input_mask=input_mask, output_mask=output_mask,
    )
    result.verification = verify_linear_trail(result.trail, rounds)
    result.verified = bool(result.verification.get("ok"))
    return result


def verify_trail(trail: List[Dict[str, Any]], rounds: Optional[int] = None) -> Dict[str, Any]:
    return spn_verify(SPEC, trail, rounds)


def verify_linear_trail(trail: List[Dict[str, Any]], rounds: Optional[int] = None) -> Dict[str, Any]:
    return spn_verify_linear(SPEC, trail, rounds)


def as_dict(result) -> Dict[str, Any]:
    data = result.as_dict()
    data["cipher"] = "sha3"
    linear = str(data.get("method") or "") == "linear"
    data["model_boundary"] = (
        "Keccak-f[1600] reduced rounds; chi 5-bit LAT + theta/rho/pi; iota omitted"
        if linear else
        "Keccak-f[1600] reduced rounds; chi 5-bit DDT + theta/rho/pi; iota omitted"
    )
    data["kind"] = "sbox-linear-characteristic" if linear else "sbox-differential-characteristic"
    return data
