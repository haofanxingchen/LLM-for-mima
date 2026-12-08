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
            "engine": "planned",
            "objective": "weight",
            "status": "planned",
            "description": "ARX modular-addition constraints (Lipmaa-Moriai / SAT bit-vector).",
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
    raise NotImplementedError(
        f"search '{method}' for '{cipher}' is not implemented yet; "
        f"see `symagent methods` for the current matrix"
    )
