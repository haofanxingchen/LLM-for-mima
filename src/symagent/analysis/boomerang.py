"""Boomerang characteristic search for bit-permutation SPN ciphers.

A basic boomerang combines an upper differential ``alpha -> beta`` over E0 and
a lower differential ``beta -> delta`` over E1.  If the two trails have
probabilities p and q, the quartet probability is p^2 q^2.

This module searches the two trails with the existing SPN model, enforces the
shared middle difference, and reports the characteristic estimate.  It does not
sample quartets and does not prove the switching property for a specific
cipher; results are labelled heuristic/estimate.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .spn import SpnSpec, search as spn_search, verify_trail as spn_verify


@dataclass
class BoomerangEstimate:
    cipher: str
    upper_rounds: int
    lower_rounds: int
    total_rounds: int
    upper_probability_log2: float
    lower_probability_log2: float
    boomerang_log2: float
    quartets_log2: float
    data_log2: float
    middle_diff: str
    input_diff: str
    output_diff: str
    upper_trail: List[Dict[str, Any]]
    lower_trail: List[Dict[str, Any]]
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False
    assumptions: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "boomerang",
            "kind": "boomerang-characteristic",
            "status": "heuristic",
            "upper_rounds": self.upper_rounds,
            "lower_rounds": self.lower_rounds,
            "total_rounds": self.total_rounds,
            "upper_probability_log2": self.upper_probability_log2,
            "lower_probability_log2": self.lower_probability_log2,
            "boomerang_log2": self.boomerang_log2,
            "quartets_log2": self.quartets_log2,
            "data_log2": self.data_log2,
            "middle_diff": self.middle_diff,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "upper_trail": self.upper_trail,
            "lower_trail": self.lower_trail,
            "verification": self.verification,
            "verified": self.verified,
            "assumptions": self.assumptions,
        }


def plan(spec: SpnSpec, upper_rounds: int, lower_rounds: int,
         timeout: float = 60.0, workers: int = 8,
         objective: str = "weight") -> BoomerangEstimate:
    upper = spn_search(
        spec, upper_rounds, objective=objective, timeout=timeout, workers=workers
    )
    if not upper.trail:
        raise RuntimeError(f"{spec.name}: no upper trail for {upper_rounds} rounds")
    middle = int(upper.output_diff, 16)
    lower = spn_search(
        spec, lower_rounds, objective=objective, timeout=timeout, workers=workers,
        input_diff=middle,
    )
    if not lower.trail:
        raise RuntimeError(f"{spec.name}: no lower trail with middle diff {middle:x}")
    if int(lower.input_diff, 16) != middle:
        raise RuntimeError("lower trail does not start at the upper output difference")
    p = float(upper.probability_log2)
    q = float(lower.probability_log2)
    boomerang = 2.0 * (p + q)
    quartets = -boomerang
    data = quartets + 2.0  # four texts per quartet => log2(4)=2
    verification = {
        "upper": spn_verify(spec, upper.trail, upper_rounds),
        "lower": spn_verify(spec, lower.trail, lower_rounds),
    }
    ok = bool(verification["upper"].get("ok") and verification["lower"].get("ok"))
    return BoomerangEstimate(
        cipher=spec.name,
        upper_rounds=upper_rounds,
        lower_rounds=lower_rounds,
        total_rounds=upper_rounds + lower_rounds,
        upper_probability_log2=round(p, 6),
        lower_probability_log2=round(q, 6),
        boomerang_log2=round(boomerang, 6),
        quartets_log2=round(quartets, 6),
        data_log2=round(data, 6),
        middle_diff=f"{middle:016x}",
        input_diff=upper.input_diff,
        output_diff=lower.output_diff,
        upper_trail=upper.trail,
        lower_trail=lower.trail,
        verification=verification,
        verified=ok,
        assumptions=[
            "basic boomerang: upper p and lower q are independent",
            "quartet probability = p^2 q^2",
            "quartets = 2^(-2*(log2 p + log2 q)); data adds log2(4)=2",
            "not sampled; switching property is assumed, not proven",
        ],
    )


def plan_for(cipher: str, upper_rounds: int, lower_rounds: int,
             timeout: float = 60.0, workers: int = 8,
             objective: str = "weight") -> BoomerangEstimate:
    from .spn_ciphers import DIVISION_SPECS

    spec = DIVISION_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(f"boomerang planner supports {sorted(DIVISION_SPECS)}, not {cipher!r}")
    return plan(spec, upper_rounds, lower_rounds,
                timeout=timeout, workers=workers, objective=objective)


def to_markdown(result: BoomerangEstimate) -> str:
    lines = [
        "# Boomerang 特征估计",
        "",
        f"- 算法：`{result.cipher}`",
        f"- 上/下轮数：{result.upper_rounds} + {result.lower_rounds} = {result.total_rounds}",
        f"- 结论：`{result.verification}`",
        "",
        "| 指标 | 值 |",
        "| --- | ---: |",
        f"| upper p log2 | {result.upper_probability_log2} |",
        f"| lower q log2 | {result.lower_probability_log2} |",
        f"| boomerang log2 | {result.boomerang_log2} |",
        f"| quartets log2 | {result.quartets_log2} |",
        f"| data log2 | {result.data_log2} |",
        f"| middle diff | `{result.middle_diff}` |",
        "",
        "## 假设",
        "",
    ]
    for item in result.assumptions:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
