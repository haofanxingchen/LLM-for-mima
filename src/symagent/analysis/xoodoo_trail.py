"""Xoodoo permutation differential search.

Xoodoo's chi layer is a 3-bit S-box applied to each bit position across the
three y-lanes.  Theta/rho are GF(2)-linear; iota and round constants cancel in
XOR differences.  The generic S-then-L model therefore applies with 384 bits,
3-bit groups, and a custom linear layer.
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

MASK32 = 0xFFFFFFFF
BITS = 384
LANES = 12


def _rol(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (32 - amount))) & MASK32


def _sbox3(value: int) -> int:
    y0 = value & 1
    y1 = (value >> 1) & 1
    y2 = (value >> 2) & 1
    return (
        (y0 ^ ((~y1 & 1) & y2))
        | ((y1 ^ ((~y2 & 1) & y0)) << 1)
        | ((y2 ^ ((~y0 & 1) & y1)) << 2)
    )


SBOX = tuple(_sbox3(x) for x in range(8))


def linear(value: int) -> int:
    """True inter-chi Xoodoo linear propagation: rho_west(theta(rho_east(state)))."""
    lanes = [(value >> (32 * i)) & MASK32 for i in range(LANES)]
    # rho east (end of previous round, immediately after chi)
    for x in range(4):
        lanes[x + 4] = _rol(lanes[x + 4], 1)
    old = lanes[:]
    for x in range(4):
        lanes[x + 8] = _rol(old[((x - 2) % 4) + 8], 8)
    # theta (start of next round)
    p = [lanes[x] ^ lanes[x + 4] ^ lanes[x + 8] for x in range(4)]
    e = [_rol(p[(x - 1) % 4], 5) ^ _rol(p[(x - 1) % 4], 14) for x in range(4)]
    for x in range(4):
        for y in range(3):
            lanes[x + 4 * y] ^= e[x]
    # rho west (immediately before next chi)
    old = lanes[:]
    for x in range(4):
        lanes[x + 4] = old[((x - 1) % 4) + 4]
    for x in range(4):
        lanes[x + 8] = _rol(lanes[x + 8], 11)
    out = 0
    for i, lane in enumerate(lanes):
        out |= (lane & MASK32) << (32 * i)
    return out


GROUPS = tuple(
    (32 * x + bit, 32 * (x + 4) + bit, 32 * (x + 8) + bit)
    for x in range(4)
    for bit in range(32)
)

SPEC = SpnSpec(
    name="Xoodoo",
    block_bits=BITS,
    sbox=SBOX,
    sbox_bits=3,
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
    data["cipher"] = "xoodoo"
    data.setdefault("model_boundary", "first N of 12 Xoodoo rounds; chi LAT + theta/rho")
    return data
