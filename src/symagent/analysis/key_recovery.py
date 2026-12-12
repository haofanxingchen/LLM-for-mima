"""Transparent key-recovery cost planner for SPN differential trails.

This is the bridge between a distinguisher and an attack estimate.  It does not
recover keys and does not guess a key schedule: it computes a conservative plan
from the active S-boxes in the recovery rounds, the trail probability, and the
number of guessed key bits, and records every assumption.

The model is intentionally simple:

    data_log2   = log2(target_pairs) - probability_log2
    guessed     = active_recovery_sboxes * sbox_bits
    time_log2   = data_log2 + guessed - filter_bits + partial_cost_log2
    memory_log2 = guessed

For more than one recovery round the planner assumes every S-box in the extra
rounds is active (worst case).  A dedicated key-schedule/guess-order model can
tighten this later.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .spn import SpnSpec, build_ddt, search as spn_search


def _log2(value: float) -> float:
    return math.log2(value)


def _poisson_at_least(k: int, lam: float) -> float:
    if k <= 0:
        return 1.0
    if lam <= 0:
        return 0.0
    term = math.exp(-lam)
    cdf = term
    for i in range(1, k):
        term *= lam / i
        cdf += term
    return max(0.0, min(1.0, 1.0 - cdf))


def active_groups(spec: SpnSpec, value: int) -> int:
    return sum(
        1 for group in spec.groups_resolved
        if any((value >> bit) & 1 for bit in group)
    )


def trail_probability_log2(spec: SpnSpec, trail: List[Dict[str, Any]]) -> float:
    ddt = build_ddt(spec.sbox)
    total = 0.0
    for entry in trail:
        for item in entry.get("sboxes") or []:
            din = int(item.get("din") or 0)
            dout = int(item.get("dout") or 0)
            count = ddt[din][dout]
            if count == 0:
                raise ValueError(f"invalid DDT transition {din}->{dout}")
            total += math.log2(count / float(1 << spec.sbox_bits))
    return total


@dataclass
class RecoveryPlan:
    cipher: str
    distinguisher_rounds: int
    recovery_rounds: int
    total_rounds: int
    key_bits: int
    block_bits: int
    probability_log2: float
    data_log2: float
    active_recovery_sboxes: int
    guessed_key_bits: int
    filter_bits: float
    partial_cost_log2: float
    time_log2: float
    memory_log2: float
    target_pairs: int
    success_probability: float
    brute_force_log2: float
    gain_bits: float
    verdict: str
    assumptions: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["method"] = "key-recovery"
        data["kind"] = "recovery-plan"
        return data


def plan_from_trail(spec: SpnSpec, trail: List[Dict[str, Any]], *,
                    key_bits: int, recovery_rounds: int = 1,
                    target_pairs: int = 2, filter_bits: Optional[float] = None,
                    partial_cost_log2: float = 0.0) -> RecoveryPlan:
    if not trail:
        raise ValueError("trail must not be empty")
    if recovery_rounds < 1:
        raise ValueError("recovery_rounds must be >= 1")
    p_log2 = trail_probability_log2(spec, trail)
    data_log2 = _log2(target_pairs) - p_log2
    last = trail[-1]
    output_hex = last.get("after_linear") or last.get("after_sbox") or "0"
    output = int(str(output_hex), 16)
    first_active = active_groups(spec, output)
    groups = len(spec.groups_resolved)
    active_total = first_active + (recovery_rounds - 1) * groups
    guessed = active_total * spec.sbox_bits
    if filter_bits is None:
        filter_bits = float(min(spec.block_bits, first_active * spec.sbox_bits))
    time_log2 = data_log2 + guessed - filter_bits + partial_cost_log2
    memory_log2 = float(guessed)
    success = _poisson_at_least(target_pairs, target_pairs)
    gain = key_bits - time_log2
    notes: List[str] = []
    if data_log2 > spec.block_bits:
        verdict = "data_bound"
        notes.append("data exceeds the full codebook; this plan is infeasible")
    elif time_log2 >= key_bits:
        verdict = "no_gain"
        notes.append("time is not below brute-force key search")
    else:
        verdict = "better_than_bruteforce"
    if guessed > key_bits:
        notes.append("guessed key bits exceed the key size; check key schedule sharing")
    assumptions = [
        f"data pairs = target_pairs / p = {target_pairs} / 2^({p_log2:.3f})",
        f"active recovery S-boxes = {first_active} first round + "
        f"{(recovery_rounds - 1) * groups} worst-case extra rounds",
        f"guessed key bits = active S-boxes * {spec.sbox_bits}",
        "time = data_log2 + guessed - filter_bits + partial_cost_log2",
        "memory = guessed key bits (counter array)",
        "key schedule sharing is ignored; extra recovery rounds assume all S-boxes active",
    ]
    return RecoveryPlan(
        cipher=spec.name,
        distinguisher_rounds=len(trail),
        recovery_rounds=recovery_rounds,
        total_rounds=len(trail) + recovery_rounds,
        key_bits=key_bits,
        block_bits=spec.block_bits,
        probability_log2=round(p_log2, 4),
        data_log2=round(data_log2, 4),
        active_recovery_sboxes=active_total,
        guessed_key_bits=guessed,
        filter_bits=float(filter_bits),
        partial_cost_log2=float(partial_cost_log2),
        time_log2=round(time_log2, 4),
        memory_log2=round(memory_log2, 4),
        target_pairs=target_pairs,
        success_probability=round(success, 4),
        brute_force_log2=float(key_bits),
        gain_bits=round(gain, 4),
        verdict=verdict,
        assumptions=assumptions,
        notes=notes,
    )


def plan_from_search(cipher: str, rounds: int, *, key_bits: int,
                     recovery_rounds: int = 1, objective: str = "weight",
                     timeout: float = 60.0, workers: int = 8,
                     target_pairs: int = 2) -> RecoveryPlan:
    from .spn_ciphers import DIVISION_SPECS

    spec = DIVISION_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(
            f"key-recovery planner supports {sorted(DIVISION_SPECS)}, not {cipher!r}"
        )
    result = spn_search(
        spec, rounds, objective=objective, timeout=timeout, workers=workers
    )
    if not result.trail:
        raise RuntimeError(f"no differential trail for {cipher} {rounds} rounds")
    return plan_from_trail(
        spec, result.trail, key_bits=key_bits,
        recovery_rounds=recovery_rounds, target_pairs=target_pairs,
    )


def to_markdown(plan: RecoveryPlan) -> str:
    lines = [
        "# 密钥恢复成本规划",
        "",
        f"- 算法：`{plan.cipher}`",
        f"- 区分器轮数：{plan.distinguisher_rounds}",
        f"- 恢复轮数：{plan.recovery_rounds}",
        f"- 总轮数：{plan.total_rounds}",
        f"- 结论：**{plan.verdict}**",
        "",
        "| 指标 | 值 |",
        "| --- | ---: |",
        f"| key bits | {plan.key_bits} |",
        f"| block bits | {plan.block_bits} |",
        f"| trail probability log2 | {plan.probability_log2} |",
        f"| data log2 | {plan.data_log2} |",
        f"| active recovery S-boxes | {plan.active_recovery_sboxes} |",
        f"| guessed key bits | {plan.guessed_key_bits} |",
        f"| filter bits | {plan.filter_bits} |",
        f"| time log2 | {plan.time_log2} |",
        f"| memory log2 | {plan.memory_log2} |",
        f"| success probability | {plan.success_probability} |",
        f"| brute force log2 | {plan.brute_force_log2} |",
        f"| gain bits | {plan.gain_bits} |",
        "",
        "## 假设",
        "",
    ]
    for item in plan.assumptions:
        lines.append(f"- {item}")
    if plan.notes:
        lines.extend(["", "## 风险", ""])
        for item in plan.notes:
            lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
