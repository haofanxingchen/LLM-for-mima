"""PRINCE forward-round differential search.

PRINCE's first five rounds are the standard ``S -> M`` SPN form; keys and round
constants cancel in XOR differences.  This module models those forward rounds
only.  The middle involution (S, M', S^-1) and the five inverse rounds are not
included yet, so this is explicitly a reduced/partial model.

Do not use it to claim a full PRINCE characteristic.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..ciphers.prince import SBOX, _m_layer
from .spn import SpnSpec, search as spn_search, verify_trail as spn_verify

SPEC = SpnSpec(
    name="PRINCE-forward",
    block_bits=64,
    sbox=tuple(SBOX),
    sbox_bits=4,
    linear_fn=_m_layer,
)


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           workers: int = 8, verbose: int = 0,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None):
    if rounds > 5:
        raise NotImplementedError(
            "PRINCE model currently covers only the five forward S/M rounds; "
            "the middle involution and inverse rounds are not modeled"
        )
    result = spn_search(
        SPEC, rounds, objective=objective, timeout=timeout,
        workers=workers, verbose=verbose, input_diff=input_diff, output_diff=output_diff,
    )
    result.verification = verify_trail(result.trail, rounds)
    result.verified = bool(result.verification.get("ok"))
    return result


def verify_trail(trail: List[Dict[str, Any]], rounds: Optional[int] = None) -> Dict[str, Any]:
    check = spn_verify(SPEC, trail, rounds)
    if check.get("ok"):
        check["boundary"] = "forward S/M rounds only; not a full PRINCE characteristic"
    return check


def as_dict(result) -> Dict[str, Any]:
    data = result.as_dict()
    data["cipher"] = "prince"
    data["model_boundary"] = "forward S/M rounds only; middle/inverse rounds not modeled"
    return data
