"""PHOTON permutation differential search.

PHOTON-128/16/16 has a 144-bit state (18 bytes / 36 nibbles).  Its permutation
is S-box then a linear layer of row rotations and a 6x6 MDS matrix over
GF(2^4).  Constants and round constants cancel in XOR differences, so the
generic S-then-L SPN model applies with 4-bit groups and a custom linear
function.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..ciphers.photon import A144, D, SBOX, STATE_BYTES, _mul
from .spn import (
    SpnSpec,
    search as spn_search,
    search_linear as spn_search_linear,
    verify_linear_trail as spn_verify_linear,
    verify_trail as spn_verify,
)

BITS = 144
MASK24 = 0xFFFFFF


def linear(value: int) -> int:
    cells = list(value.to_bytes(STATE_BYTES, "big"))
    # Row rotations.
    for i in range(1, D):
        packed = (cells[i * 3] << 16) | (cells[i * 3 + 1] << 8) | cells[i * 3 + 2]
        packed = ((packed << (4 * i)) | (packed >> (4 * (D - i)))) & MASK24
        cells[i * 3] = (packed >> 16) & 0xFF
        cells[i * 3 + 1] = (packed >> 8) & 0xFF
        cells[i * 3 + 2] = packed & 0xFF
    # MixColumns over 6 columns, 6 rows.
    for col in range(D):
        vector = []
        for row in range(D):
            byte = cells[(col + D * row) // 2]
            vector.append((byte >> 4) if col % 2 == 0 else (byte & 0xF))
        mixed = [0] * D
        for row in range(D):
            acc = 0
            for index in range(D):
                acc ^= _mul(A144[D * row + index], vector[index])
            mixed[row] = acc
        for row in range(D):
            pos = (col + D * row) // 2
            if col % 2 == 0:
                cells[pos] = (cells[pos] & 0x0F) | (mixed[row] << 4)
            else:
                cells[pos] = (cells[pos] & 0xF0) | mixed[row]
    return int.from_bytes(bytes(cells), "big")


SPEC = SpnSpec(
    name="PHOTON",
    block_bits=BITS,
    sbox=tuple(SBOX),
    sbox_bits=4,
    linear_fn=linear,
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
    data["cipher"] = "photon"
    data.setdefault("model_boundary", "first N of 12 PHOTON-256 permutation rounds")
    return data
