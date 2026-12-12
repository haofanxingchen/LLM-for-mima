"""CRAFT differential characteristic search via the generic SPN model.

CRAFT's round is linear-first: ``x -> M(x) -> P -> S``.  We use the transformed
state ``y = M(x)``, in which the round is the standard S-then-linear form::

    y_{r+1} = M(P(S(y_r))) = L(S(y_r)),  L = M o P

The generic SPN model searches in y-space; result input/output differences are
converted back to the cipher's x-space with M^{-1}.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

from ..ciphers.craft import P, SBOX, _mix_column
from .spn import SpnSpec, search as spn_search, verify_trail as spn_verify


def _unpack(value: int) -> List[int]:
    return [(value >> (4 * (15 - i))) & 0xF for i in range(16)]


def _pack(cells: List[int]) -> int:
    out = 0
    for cell in cells:
        out = (out << 4) | (cell & 0xF)
    return out


def mix(value: int) -> int:
    cells = _unpack(value)
    _mix_column(cells)
    return _pack(cells)


def inv_mix(value: int) -> int:
    b = _unpack(value)
    a = [0] * 16
    # _mix_column:
    #   b[i]   = a[i] ^ a[i+8] ^ a[i+12]
    #   b[i+4] = a[i+4] ^ a[i+12]
    #   b[8:]  = a[8:]
    for i in range(8, 16):
        a[i] = b[i]
    for i in range(4):
        a[i + 12] = b[i + 12]
        a[i + 4] = b[i + 4] ^ a[i + 12]
        a[i] = b[i] ^ a[i + 8] ^ a[i + 12]
    return _pack(a)


def perm(value: int) -> int:
    cells = _unpack(value)
    temp = [0] * 16
    for i in range(16):
        temp[P[i]] = cells[i]
    return _pack(temp)


def linear(value: int) -> int:
    return mix(perm(value))


SPEC = SpnSpec(
    name="CRAFT",
    block_bits=64,
    sbox=tuple(SBOX),
    sbox_bits=4,
    linear_fn=linear,
)


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           workers: int = 8, verbose: int = 0,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None):
    # Endpoints are supplied in cipher x-space; the model works in y-space.
    y_in = mix(input_diff) if input_diff is not None else None
    y_out = mix(output_diff) if output_diff is not None else None
    result = spn_search(
        SPEC, rounds, objective=objective, timeout=timeout,
        workers=workers, verbose=verbose, input_diff=y_in, output_diff=y_out,
    )
    if result.input_diff:
        result.input_diff = f"{inv_mix(int(result.input_diff, 16)):016x}"
    if result.output_diff:
        result.output_diff = f"{inv_mix(int(result.output_diff, 16)):016x}"
    result.verification = verify_trail(result.trail, rounds)
    result.verified = bool(result.verification.get("ok"))
    return result


def verify_trail(trail: List[Dict[str, Any]], rounds: Optional[int] = None) -> Dict[str, Any]:
    check = spn_verify(SPEC, trail, rounds)
    if not check.get("ok"):
        return check
    # Independent endpoint check in cipher x-space.
    first = trail[0]["input_diff"]
    last = trail[-1]["after_linear"]
    check["x_input_diff"] = f"{inv_mix(int(first, 16)):016x}"
    check["x_output_diff"] = f"{inv_mix(int(last, 16)):016x}"
    return check


def as_dict(result) -> Dict[str, Any]:
    data = result.as_dict()
    data["cipher"] = "craft"
    data["state_space"] = "x-space endpoints; y=M(x) trail"
    return data
