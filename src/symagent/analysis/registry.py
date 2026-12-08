from __future__ import annotations

from typing import Any, Dict, List

from . import present_diff


def methods() -> List[Dict[str, str]]:
    return [
        {
            "cipher": "present",
            "method": "differential",
            "engine": "sat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "XOR differential characteristic search via weighted partial MaxSAT (PySAT/RC2).",
        },
        {
            "cipher": "speck",
            "method": "differential",
            "engine": "arx-dp-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "Exact modular-addition differential probability (carry DP) + stochastic beam search for SPECK trails.",
        },
        {
            "cipher": "aes",
            "method": "differential",
            "engine": "planned",
            "objective": "active",
            "status": "planned",
            "description": "AES active S-box / wide-trail search.",
        },
    ]


def run_search(cipher: str, method: str, rounds: int, objective: str = "weight",
               timeout: float = 60.0, **kwargs: Any) -> Dict[str, Any]:
    cipher = cipher.lower()
    method = method.lower()
    if cipher == "present" and method == "differential":
        return present_diff.search(rounds, objective=objective, timeout=timeout, **kwargs).as_dict()
    if cipher == "speck" and method == "differential":
        from . import arx

        variant = kwargs.pop("variant", None) or "SPECK32/64"
        result = arx.beam_search_speck(
            variant,
            rounds,
            beam_width=int(kwargs.pop("beam_width", 20)),
            candidates=int(kwargs.pop("candidates", 80)),
            seed=int(kwargs.pop("seed", 0)),
        )
        data = result.as_dict()
        verification = arx.verify_speck_trail(result.trail, result.word_bits)
        data["verification"] = verification
        data["verified"] = bool(verification.get("ok"))
        return data
    raise NotImplementedError(
        f"search '{method}' for '{cipher}' is not implemented yet; "
        f"see `symagent methods` for the current matrix"
    )
