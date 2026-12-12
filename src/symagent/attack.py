"""Key-recovery cost accounting.

The platform can already find and statistically confirm distinguishers.  The
missing bridge is the *attack* layer: data/time/memory for guessing key bits,
filtering wrong pairs, and comparing the result with brute force.  This module
is deliberately a transparent calculator, not a solver: every number has a
formula and the assumptions are recorded.

It supports the two most common statistical distinguishers:

* differential: p = 2^probability_log2, pairs ~ target_pairs / p;
* linear: c = 2^correlation_log2, pairs ~ target_pairs / c^2.

Impossible-differential/integral attacks have different filtering models and
should use the explicit fields in ``AttackEstimate`` (or a future dedicated
model) rather than being forced into these formulas.
"""

from __future__ import annotations

import math
import sqlite3
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .db import query_one
from .research import pipeline


def _log2(value: float) -> float:
    if value <= 0:
        raise ValueError("log2 argument must be positive")
    return math.log2(value)


def _poisson_at_least(k: int, lam: float) -> float:
    """P(X >= k) for X ~ Poisson(lam), stable for small k."""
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


@dataclass
class AttackEstimate:
    cipher: str
    method: str
    distinguisher_rounds: Optional[int]
    key_recovery_rounds: int
    total_rounds: Optional[int]
    key_bits: int
    block_bits: int
    guessed_key_bits: int
    filter_bits: float
    partial_cost_log2: float
    target_pairs: int
    data_log2: float
    time_log2: float
    memory_log2: float
    success_probability: float
    brute_force_log2: float
    gain_bits: float
    verdict: str
    assumptions: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


def estimate_differential(
    cipher: str,
    probability_log2: float,
    key_bits: int,
    block_bits: int,
    guessed_key_bits: int,
    distinguisher_rounds: Optional[int] = None,
    key_recovery_rounds: int = 0,
    target_pairs: int = 2,
    filter_bits: float = 0.0,
    partial_cost_log2: float = 0.0,
    memory_bytes_per_candidate: float = 1.0,
) -> AttackEstimate:
    if key_bits <= 0 or block_bits <= 0:
        raise ValueError("key_bits and block_bits must be positive")
    if guessed_key_bits < 0 or guessed_key_bits > key_bits:
        raise ValueError("guessed_key_bits must be between 0 and key_bits")
    if target_pairs < 1:
        raise ValueError("target_pairs must be >= 1")
    if probability_log2 > 0:
        raise ValueError("probability_log2 must be <= 0")
    p = 2.0 ** float(probability_log2)
    pairs = target_pairs / p
    data_log2 = _log2(pairs)
    time_log2 = data_log2 + guessed_key_bits - float(filter_bits) + float(partial_cost_log2)
    memory_log2 = guessed_key_bits + _log2(memory_bytes_per_candidate)
    success = _poisson_at_least(target_pairs, target_pairs)
    return _finish(
        cipher=cipher, method="differential",
        distinguisher_rounds=distinguisher_rounds,
        key_recovery_rounds=key_recovery_rounds,
        key_bits=key_bits, block_bits=block_bits,
        guessed_key_bits=guessed_key_bits, filter_bits=filter_bits,
        partial_cost_log2=partial_cost_log2, target_pairs=target_pairs,
        data_log2=data_log2, time_log2=time_log2, memory_log2=memory_log2,
        success_probability=success,
        assumptions=[
            f"data pairs = target_pairs / p = {target_pairs} / 2^({probability_log2})",
            "time = data_log2 + guessed_key_bits - filter_bits + partial_cost_log2",
            "memory = guessed_key_bits + log2(bytes per candidate)",
        ],
    )


def estimate_linear(
    cipher: str,
    correlation_log2: float,
    key_bits: int,
    block_bits: int,
    guessed_key_bits: int,
    distinguisher_rounds: Optional[int] = None,
    key_recovery_rounds: int = 0,
    target_pairs: int = 2,
    filter_bits: float = 0.0,
    partial_cost_log2: float = 0.0,
    memory_bytes_per_candidate: float = 1.0,
) -> AttackEstimate:
    if key_bits <= 0 or block_bits <= 0:
        raise ValueError("key_bits and block_bits must be positive")
    if guessed_key_bits < 0 or guessed_key_bits > key_bits:
        raise ValueError("guessed_key_bits must be between 0 and key_bits")
    if target_pairs < 1:
        raise ValueError("target_pairs must be >= 1")
    if correlation_log2 > 0:
        raise ValueError("correlation_log2 must be <= 0")
    c = 2.0 ** float(correlation_log2)
    pairs = target_pairs / (c * c)
    data_log2 = _log2(pairs)
    time_log2 = data_log2 + guessed_key_bits - float(filter_bits) + float(partial_cost_log2)
    memory_log2 = guessed_key_bits + _log2(memory_bytes_per_candidate)
    success = _poisson_at_least(target_pairs, target_pairs)
    return _finish(
        cipher=cipher, method="linear",
        distinguisher_rounds=distinguisher_rounds,
        key_recovery_rounds=key_recovery_rounds,
        key_bits=key_bits, block_bits=block_bits,
        guessed_key_bits=guessed_key_bits, filter_bits=filter_bits,
        partial_cost_log2=partial_cost_log2, target_pairs=target_pairs,
        data_log2=data_log2, time_log2=time_log2, memory_log2=memory_log2,
        success_probability=success,
        assumptions=[
            f"data pairs = target_pairs / c^2 = {target_pairs} / 2^(2*{correlation_log2})",
            "time = data_log2 + guessed_key_bits - filter_bits + partial_cost_log2",
            "memory = guessed_key_bits + log2(bytes per candidate)",
        ],
    )


def _finish(**kwargs: Any) -> AttackEstimate:
    data_log2 = float(kwargs["data_log2"])
    time_log2 = float(kwargs["time_log2"])
    memory_log2 = float(kwargs["memory_log2"])
    key_bits = int(kwargs["key_bits"])
    block_bits = int(kwargs["block_bits"])
    gain = key_bits - time_log2
    notes: List[str] = []
    if data_log2 > block_bits:
        verdict = "data_bound"
        notes.append("data exceeds the full codebook; this parameter choice is infeasible")
    elif time_log2 >= key_bits:
        verdict = "no_gain"
        notes.append("time is not below brute-force key search")
    else:
        verdict = "better_than_bruteforce"
    if memory_log2 > key_bits:
        notes.append("memory exceeds 2^key_bits; check whether this is acceptable")
    if kwargs["guessed_key_bits"] > key_bits:
        notes.append("guessed key bits exceed the key size")
    return AttackEstimate(
        cipher=kwargs["cipher"],
        method=kwargs["method"],
        distinguisher_rounds=kwargs.get("distinguisher_rounds"),
        key_recovery_rounds=int(kwargs.get("key_recovery_rounds", 0)),
        total_rounds=(
            int(kwargs["distinguisher_rounds"]) + int(kwargs.get("key_recovery_rounds", 0))
            if kwargs.get("distinguisher_rounds") is not None else None
        ),
        key_bits=key_bits,
        block_bits=block_bits,
        guessed_key_bits=int(kwargs["guessed_key_bits"]),
        filter_bits=float(kwargs["filter_bits"]),
        partial_cost_log2=float(kwargs["partial_cost_log2"]),
        target_pairs=int(kwargs["target_pairs"]),
        data_log2=round(data_log2, 4),
        time_log2=round(time_log2, 4),
        memory_log2=round(memory_log2, 4),
        success_probability=round(float(kwargs["success_probability"]), 4),
        brute_force_log2=float(key_bits),
        gain_bits=round(gain, 4),
        verdict=verdict,
        assumptions=list(kwargs.get("assumptions") or []),
        notes=notes,
    )


def from_experiment(
    conn: sqlite3.Connection,
    ident: Any,
    key_bits: Optional[int] = None,
    block_bits: Optional[int] = None,
    guessed_key_bits: int = 0,
    **kwargs: Any,
) -> AttackEstimate:
    """Build an attack estimate from a recorded trail experiment."""
    exp = pipeline.get_experiment(conn, ident)
    if not exp:
        raise ValueError(f"experiment not found: {ident}")
    method = str(exp.get("method") or "differential")
    best = exp.get("best_result") or {}
    rounds = best.get("rounds")
    if method.startswith("linear"):
        value = best.get("correlation_log2")
        if value is None:
            value = best.get("probability_log2")
        if value is None:
            raise ValueError("experiment has no correlation_log2")
        return estimate_linear(
            str(exp.get("cipher_slug")), float(value),
            key_bits=key_bits or 128, block_bits=block_bits or 128,
            guessed_key_bits=guessed_key_bits,
            distinguisher_rounds=int(rounds) if rounds is not None else None,
            **kwargs,
        )
    value = best.get("probability_log2")
    if value is None:
        raise ValueError("experiment has no probability_log2")
    return estimate_differential(
        str(exp.get("cipher_slug")), float(value),
        key_bits=key_bits or 128, block_bits=block_bits or 128,
        guessed_key_bits=guessed_key_bits,
        distinguisher_rounds=int(rounds) if rounds is not None else None,
        **kwargs,
    )


def from_attack_record(
    conn: sqlite3.Connection,
    ident: Any,
    key_bits: Optional[int] = None,
    block_bits: Optional[int] = None,
    guessed_key_bits: int = 0,
    target_pairs: int = 2,
    filter_bits: float = 0.0,
    partial_cost_log2: float = 0.0,
    memory_bytes_per_candidate: float = 1.0,
) -> AttackEstimate:
    """Estimate an attack from a structured KB record.

    Only differential/linear records have a formula-compatible probability
    field.  The key/block size is taken from the cipher variant when possible;
    the base cipher row is the fallback.
    """
    if not str(ident).isdigit():
        raise ValueError("attack id must be numeric")
    attack_row = query_one(conn, "SELECT * FROM attacks WHERE id=?", (int(ident),))
    if not attack_row:
        raise ValueError(f"attack not found: {ident}")
    attack = dict(attack_row)
    attack_type = str(attack.get("attack_type") or "")
    if attack_type not in ("differential", "linear"):
        raise ValueError(
            f"attack type {attack_type!r} is not supported by the differential/linear cost model"
        )
    probability = attack.get("probability_log2")
    if probability is None:
        raise ValueError(f"attack {ident} has no probability_log2")
    cipher = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (attack["cipher_slug"],))
    if not cipher:
        raise ValueError(f"cipher not found: {attack['cipher_slug']}")
    variant = query_one(
        conn,
        "SELECT * FROM cipher_variants WHERE cipher_slug=? AND name=?",
        (attack["cipher_slug"], attack.get("variant")),
    )
    key_bits = key_bits or (dict(variant).get("key_bits") if variant else None) or cipher["key_bits"]
    block_bits = block_bits or (dict(variant).get("block_bits") if variant else None) or cipher["block_bits"]
    if not key_bits or not block_bits:
        raise ValueError(f"cipher {attack['cipher_slug']} has no key/block size metadata")
    distinguisher = attack.get("distinguisher_rounds") or attack.get("rounds_broken")
    key_recovery = 0
    if attack.get("rounds_broken") and distinguisher:
        key_recovery = max(0, int(attack["rounds_broken"]) - int(distinguisher))
    common = dict(
        key_bits=int(key_bits),
        block_bits=int(block_bits),
        guessed_key_bits=guessed_key_bits,
        distinguisher_rounds=int(distinguisher) if distinguisher is not None else None,
        key_recovery_rounds=key_recovery,
        target_pairs=target_pairs,
        filter_bits=filter_bits,
        partial_cost_log2=partial_cost_log2,
        memory_bytes_per_candidate=memory_bytes_per_candidate,
    )
    if attack_type == "linear":
        return estimate_linear(attack["cipher_slug"], float(probability), **common)
    return estimate_differential(attack["cipher_slug"], float(probability), **common)


def to_markdown(result: AttackEstimate) -> str:
    lines = [
        "# 密钥恢复成本估算",
        "",
        f"- 算法：`{result.cipher}` / `{result.method}`",
        f"- 区分器轮数：{result.distinguisher_rounds if result.distinguisher_rounds is not None else '-'}",
        f"- 密钥恢复轮数：{result.key_recovery_rounds}",
        f"- 总轮数：{result.total_rounds if result.total_rounds is not None else '-'}",
        f"- 结论：**{result.verdict}**",
        "",
        "| 指标 | 值 |",
        "| --- | ---: |",
        f"| key bits | {result.key_bits} |",
        f"| block bits | {result.block_bits} |",
        f"| guessed key bits | {result.guessed_key_bits} |",
        f"| filter bits | {result.filter_bits} |",
        f"| data log2 | {result.data_log2} |",
        f"| time log2 | {result.time_log2} |",
        f"| memory log2 | {result.memory_log2} |",
        f"| success probability | {result.success_probability} |",
        f"| brute force log2 | {result.brute_force_log2} |",
        f"| gain bits | {result.gain_bits} |",
        "",
        "## 假设",
        "",
    ]
    for item in result.assumptions:
        lines.append(f"- {item}")
    if result.notes:
        lines.extend(["", "## 风险", ""])
        for item in result.notes:
            lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
