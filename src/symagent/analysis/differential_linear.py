"""Differential-linear characteristic estimate for SPN ciphers.

The basic differential-linear distinguisher combines a differential
``alpha -> beta`` over E0 (probability p) with a linear approximation
``beta -> delta`` over E1 (correlation c).  The heuristic estimate here is

    DL correlation = p * c
    DL bias        = p * c / 2
    data pairs     ~ 1 / (p*c)^2

This is a characteristic-level estimate; it does not sample pairs or prove the
independence assumptions.  Results are labelled heuristic/estimate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from .spn import SpnSpec, search as spn_search, search_linear, verify_trail, verify_linear_trail


@dataclass
class DifferentialLinearEstimate:
    cipher: str
    differential_rounds: int
    linear_rounds: int
    total_rounds: int
    differential_log2: float
    linear_correlation_log2: float
    dl_correlation_log2: float
    dl_bias_log2: float
    data_log2: float
    middle_diff: str
    input_diff: str
    output_mask: str
    differential_trail: List[Dict[str, Any]]
    linear_trail: List[Dict[str, Any]]
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False
    assumptions: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "differential-linear",
            "kind": "differential-linear-characteristic",
            "status": "heuristic",
            "differential_rounds": self.differential_rounds,
            "linear_rounds": self.linear_rounds,
            "total_rounds": self.total_rounds,
            "differential_log2": self.differential_log2,
            "linear_correlation_log2": self.linear_correlation_log2,
            "dl_correlation_log2": self.dl_correlation_log2,
            "dl_bias_log2": self.dl_bias_log2,
            "data_log2": self.data_log2,
            "middle_diff": self.middle_diff,
            "input_diff": self.input_diff,
            "output_mask": self.output_mask,
            "differential_trail": self.differential_trail,
            "linear_trail": self.linear_trail,
            "verification": self.verification,
            "verified": self.verified,
            "assumptions": self.assumptions,
        }


def plan(spec: SpnSpec, differential_rounds: int, linear_rounds: int,
         timeout: float = 60.0, workers: int = 8,
         objective: str = "weight") -> DifferentialLinearEstimate:
    diff = spn_search(
        spec, differential_rounds, objective=objective, timeout=timeout, workers=workers
    )
    if not diff.trail:
        raise RuntimeError(f"{spec.name}: no differential trail")
    middle = int(diff.output_diff, 16)
    lin = search_linear(
        spec, linear_rounds, objective=objective, timeout=timeout, workers=workers,
        input_mask=middle,
    )
    if not lin.trail:
        raise RuntimeError(f"{spec.name}: no linear trail from middle mask {middle:x}")
    p = float(diff.probability_log2)
    c = float(lin.probability_log2)
    dl = p + c
    data = -2.0 * dl
    verification = {
        "differential": verify_trail(spec, diff.trail, differential_rounds),
        "linear": verify_linear_trail(spec, lin.trail, linear_rounds),
    }
    ok = bool(
        verification["differential"].get("ok")
        and verification["linear"].get("ok")
        and int(lin.input_diff, 16) == middle
    )
    return DifferentialLinearEstimate(
        cipher=spec.name,
        differential_rounds=differential_rounds,
        linear_rounds=linear_rounds,
        total_rounds=differential_rounds + linear_rounds,
        differential_log2=round(p, 6),
        linear_correlation_log2=round(c, 6),
        dl_correlation_log2=round(dl, 6),
        dl_bias_log2=round(dl - 1.0, 6),
        data_log2=round(data, 6),
        middle_diff=f"{middle:016x}",
        input_diff=diff.input_diff,
        output_mask=lin.output_diff,
        differential_trail=diff.trail,
        linear_trail=lin.trail,
        verification=verification,
        verified=ok,
        assumptions=[
            "DL correlation ~= differential probability * linear correlation",
            "DL bias = correlation / 2",
            "data pairs ~ 1 / correlation^2",
            "middle mask is used as a bit mask for the linear trail",
            "not sampled; independence/switch assumptions are not proven",
        ],
    )


def plan_for(cipher: str, differential_rounds: int, linear_rounds: int,
             timeout: float = 60.0, workers: int = 8,
             objective: str = "weight") -> DifferentialLinearEstimate:
    from .spn_ciphers import DIVISION_SPECS

    spec = DIVISION_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(f"differential-linear supports {sorted(DIVISION_SPECS)}, not {cipher!r}")
    return plan(spec, differential_rounds, linear_rounds,
                timeout=timeout, workers=workers, objective=objective)


def to_markdown(result: DifferentialLinearEstimate) -> str:
    lines = [
        "# 差分-线性特征估计",
        "",
        f"- 算法：`{result.cipher}`",
        f"- 差分/线性轮数：{result.differential_rounds} + {result.linear_rounds} = {result.total_rounds}",
        "",
        "| 指标 | 值 |",
        "| --- | ---: |",
        f"| differential log2 | {result.differential_log2} |",
        f"| linear correlation log2 | {result.linear_correlation_log2} |",
        f"| DL correlation log2 | {result.dl_correlation_log2} |",
        f"| DL bias log2 | {result.dl_bias_log2} |",
        f"| data log2 | {result.data_log2} |",
        f"| middle diff | `{result.middle_diff}` |",
        f"| output mask | `{result.output_mask}` |",
        "",
        "## 假设",
        "",
    ]
    for item in result.assumptions:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
