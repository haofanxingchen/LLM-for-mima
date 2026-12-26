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
from typing import Any, Dict, List, Optional, Tuple

from ortools.sat.python import cp_model

from .spn import (
    SpnSpec,
    _gf2_inverse_rows,
    apply_linear,
    build_bct,
    build_ddt,
    search as spn_search,
    verify_trail as spn_verify,
)


def _add_xor_parity(model: cp_model.CpModel, vars_in: List[Any], out_var: Any, prefix: str) -> None:
    if not vars_in:
        model.Add(out_var == 0)
        return
    if len(vars_in) == 1:
        model.Add(out_var == vars_in[0])
        return
    if len(vars_in) == 2:
        a, b = vars_in
        model.Add(out_var <= a + b)
        model.Add(a <= out_var + b)
        model.Add(b <= out_var + a)
        model.Add(a + b + out_var <= 2)
        return
    k = model.NewIntVar(0, len(vars_in) // 2, f"{prefix}_k")
    model.Add(sum(vars_in) == 2 * k + out_var)


def _add_linear_layer(model: cp_model.CpModel, spec: SpnSpec,
                      in_bits: List[Any], out_bits: List[Any], prefix: str) -> None:
    for j, mask in enumerate(spec.linear_rows):
        src = [in_bits[i] for i in range(spec.block_bits) if (mask >> i) & 1]
        _add_xor_parity(model, src, out_bits[j], f"{prefix}_{j}")


def _bits_to_int(solver: cp_model.CpSolver, bit_vars: List[Any]) -> int:
    val = 0
    for i, var in enumerate(bit_vars):
        if solver.Value(var):
            val |= 1 << i
    return val


def joint_bct_search(spec: SpnSpec, upper_rounds: int, lower_rounds: int,
                     timeout: float = 60.0, workers: int = 8) -> BoomerangEstimate:
    """Globally optimal 1-round BCT sandwich search via a single joint CP-SAT model.

    Simultaneously optimizes ``2 * weight(E0) + weight(Em_BCT) + 2 * weight(E1)``
    over ``upper_rounds + 1 + lower_rounds`` rounds.
    """
    if upper_rounds < 1 or lower_rounds < 1:
        raise ValueError("upper_rounds and lower_rounds must be >= 1")
    SCALE = 1000
    n = 1 << spec.sbox_bits
    width = (spec.block_bits + 3) // 4
    ddt = build_ddt(spec.sbox)
    bct = build_bct(spec.sbox)
    ddt_transitions: List[Tuple[int, int, int]] = []
    for a in range(n):
        for b in range(n):
            if ddt[a][b] > 0:
                w = int(round(-math.log2(ddt[a][b] / float(n)) * SCALE))
                ddt_transitions.append((a, b, w))
    bct_transitions: List[Tuple[int, int, int]] = []
    for a in range(n):
        for b in range(n):
            if bct[a][b] > 0:
                w = int(round(-math.log2(bct[a][b] / float(n)) * SCALE))
                bct_transitions.append((a, b, w))

    model = cp_model.CpModel()
    bits = spec.block_bits
    u_in = [[model.NewBoolVar(f"ui_{r}_{i}") for i in range(bits)] for r in range(upper_rounds + 1)]
    u_out = [[model.NewBoolVar(f"uo_{r}_{i}") for i in range(bits)] for r in range(upper_rounds)]
    m_out = [model.NewBoolVar(f"mo_{i}") for i in range(bits)]
    l_in = [[model.NewBoolVar(f"li_{r}_{i}") for i in range(bits)] for r in range(lower_rounds + 1)]
    l_out = [[model.NewBoolVar(f"lo_{r}_{i}") for i in range(bits)] for r in range(lower_rounds)]

    model.AddBoolOr(u_in[0])
    model.AddBoolOr(l_in[0])

    obj_terms = []
    # E0 DDT + linear
    for r in range(upper_rounds):
        for cell, group in enumerate(spec.groups_resolved):
            sels = []
            for a, b, w in ddt_transitions:
                s = model.NewBoolVar(f"us_{r}_{cell}_{a}_{b}")
                sels.append(s)
                for k, bit in enumerate(group):
                    model.Add(u_in[r][bit] == ((a >> k) & 1)).OnlyEnforceIf(s)
                    model.Add(u_out[r][bit] == ((b >> k) & 1)).OnlyEnforceIf(s)
                if w:
                    obj_terms.append(2 * w * s)
            model.AddExactlyOne(sels)
        _add_linear_layer(model, spec, u_out[r], u_in[r + 1], f"ul_{r}")

    # Em 1-round BCT + linear
    for cell, group in enumerate(spec.groups_resolved):
        sels = []
        for a, b, w in bct_transitions:
            s = model.NewBoolVar(f"ms_{cell}_{a}_{b}")
            sels.append(s)
            for k, bit in enumerate(group):
                model.Add(u_in[upper_rounds][bit] == ((a >> k) & 1)).OnlyEnforceIf(s)
                model.Add(m_out[bit] == ((b >> k) & 1)).OnlyEnforceIf(s)
            if w:
                obj_terms.append(w * s)
        model.AddExactlyOne(sels)
    _add_linear_layer(model, spec, m_out, l_in[0], "ml")

    # E1 DDT + linear
    for r in range(lower_rounds):
        for cell, group in enumerate(spec.groups_resolved):
            sels = []
            for a, b, w in ddt_transitions:
                s = model.NewBoolVar(f"ls_{r}_{cell}_{a}_{b}")
                sels.append(s)
                for k, bit in enumerate(group):
                    model.Add(l_in[r][bit] == ((a >> k) & 1)).OnlyEnforceIf(s)
                    model.Add(l_out[r][bit] == ((b >> k) & 1)).OnlyEnforceIf(s)
                if w:
                    obj_terms.append(2 * w * s)
            model.AddExactlyOne(sels)
        _add_linear_layer(model, spec, l_out[r], l_in[r + 1], f"ll_{r}")

    model.Minimize(sum(obj_terms))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    code = solver.Solve(model)
    status = solver.StatusName(code).lower()
    if code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        raise RuntimeError(f"{spec.name}: joint BCT CP-SAT returned {status}")

    def _extract_trail(in_arr, out_arr, rcount):
        trail = []
        logp = 0.0
        for r in range(rcount):
            s_in = _bits_to_int(solver, in_arr[r])
            s_out = _bits_to_int(solver, out_arr[r])
            s_lin = _bits_to_int(solver, in_arr[r + 1])
            sboxes = []
            for idx, group in enumerate(spec.groups_resolved):
                din = _extract_group_value(s_in, group)
                dout = _extract_group_value(s_out, group)
                if din or dout:
                    logp += math.log2(ddt[din][dout] / float(n))
                    sboxes.append({"index": idx, "din": din, "dout": dout})
            trail.append({
                "round": r + 1,
                "input_diff": f"{s_in:0{width}x}",
                "after_sbox": f"{s_out:0{width}x}",
                "after_linear": f"{s_lin:0{width}x}",
                "sboxes": sboxes,
            })
        return trail, logp

    upper_trail, p = _extract_trail(u_in, u_out, upper_rounds)
    lower_trail, q = _extract_trail(l_in, l_out, lower_rounds)
    middle = _bits_to_int(solver, u_in[upper_rounds])
    lower_in = _bits_to_int(solver, l_in[0])
    bct_check = verify_bct_switch(spec, middle, lower_in)
    r_log2 = float(bct_check.get("bct_log2", 0.0))
    boomerang_val = 2.0 * (p + q) + r_log2
    quartets = -boomerang_val
    data = quartets + 2.0
    verification = {
        "upper": spn_verify(spec, upper_trail, upper_rounds),
        "bct_switch": bct_check,
        "lower": spn_verify(spec, lower_trail, lower_rounds),
        "solver_status": status,
        "joint_cpsat": True,
    }
    ok = bool(
        verification["upper"].get("ok")
        and bct_check.get("ok")
        and verification["lower"].get("ok")
    )
    return BoomerangEstimate(
        cipher=spec.name,
        upper_rounds=upper_rounds,
        lower_rounds=lower_rounds,
        total_rounds=upper_rounds + 1 + lower_rounds,
        upper_probability_log2=round(p, 6),
        lower_probability_log2=round(q, 6),
        boomerang_log2=round(boomerang_val, 6),
        quartets_log2=round(quartets, 6),
        data_log2=round(data, 6),
        middle_diff=f"{middle:0{width}x} -[BCT:{r_log2:.2f}]-> {lower_in:0{width}x}",
        input_diff=upper_trail[0]["input_diff"],
        output_diff=lower_trail[-1]["after_linear"],
        upper_trail=upper_trail,
        lower_trail=lower_trail,
        verification=verification,
        verified=ok,
        assumptions=[
            f"Joint CP-SAT ({status}) 1-round BCT sandwich (Cid et al., EUROCRYPT 2018): E0 + Em(BCT) + E1",
            f"quartet probability = p^2 * r * q^2 (r_log2 = {r_log2:.4f})",
            "quartets = 2^(-boomerang_log2); data adds log2(4)=2",
            "independent trails assumed; empirical quartet sampling not performed here",
        ],
    )


def _apply_inverse_linear(spec: SpnSpec, value: int) -> int:
    inv_rows = _gf2_inverse_rows(spec.linear_rows, spec.block_bits)
    out = 0
    for j, mask in enumerate(inv_rows):
        if (mask & value).bit_count() & 1:
            out |= 1 << j
    return out


def _extract_group_value(state: int, group: tuple[int, ...]) -> int:
    val = 0
    for k, bit in enumerate(group):
        if (state >> bit) & 1:
            val |= 1 << k
    return val


def verify_bct_switch(spec: SpnSpec, upper_out: int, lower_in: int) -> Dict[str, Any]:
    """Independently compute 1-round BCT switching probability for E_m = L o S."""
    bct = build_bct(spec.sbox)
    n = 1 << spec.sbox_bits
    gamma_after_sbox = _apply_inverse_linear(spec, lower_in)
    log2_r = 0.0
    active_switches = []
    for idx, group in enumerate(spec.groups_resolved):
        a = _extract_group_value(upper_out, group)
        b = _extract_group_value(gamma_after_sbox, group)
        entry = bct[a][b]
        if entry == 0:
            return {
                "ok": False,
                "message": f"BCT[{a}][{b}] == 0 at S-box {idx} (incompatible switch)",
                "sbox_index": idx,
                "a": a,
                "b": b,
            }
        prob_log2 = math.log2(entry / float(n))
        log2_r += prob_log2
        if a != 0 and b != 0:
            active_switches.append({
                "index": idx, "a": a, "b": b, "bct": entry,
                "prob_log2": round(prob_log2, 6),
            })
    return {
        "ok": True,
        "bct_log2": round(log2_r, 6),
        "active_switches": active_switches,
        "gamma_after_sbox": f"{gamma_after_sbox:0{(spec.block_bits + 3) // 4}x}",
    }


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
         objective: str = "weight", middle_rounds: int = 0,
         joint: bool = True) -> BoomerangEstimate:
    if middle_rounds not in (0, 1):
        raise ValueError("middle_rounds must be 0 (basic) or 1 (BCT sandwich)")
    if middle_rounds == 1 and joint and objective == "weight":
        return joint_bct_search(spec, upper_rounds, lower_rounds, timeout=timeout, workers=workers)
    width = (spec.block_bits + 3) // 4
    upper = spn_search(
        spec, upper_rounds, objective=objective, timeout=timeout, workers=workers
    )
    if not upper.trail:
        raise RuntimeError(f"{spec.name}: no upper trail for {upper_rounds} rounds")
    middle = int(upper.output_diff, 16)
    if middle_rounds == 1:
        lower = spn_search(
            spec, lower_rounds, objective=objective, timeout=timeout, workers=workers,
        )
        if not lower.trail:
            raise RuntimeError(f"{spec.name}: no lower trail for {lower_rounds} rounds")
        lower_in = int(lower.input_diff, 16)
        bct_check = verify_bct_switch(spec, middle, lower_in)
        if not bct_check.get("ok"):
            # Automatically select a BCT-compatible (preferring free non-overlapping) switch.
            bct = build_bct(spec.sbox)
            n_val = 1 << spec.sbox_bits
            candidates: List[int] = []
            for idx, group in enumerate(spec.groups_resolved):
                a = _extract_group_value(middle, group)
                if a == 0:
                    # Free ladder switch: BCT[0][1] == 2^n (prob 1).
                    gamma = 1 << group[0]
                    candidates.append(apply_linear(spec, gamma))
            if not candidates:
                for idx, group in enumerate(spec.groups_resolved):
                    a = _extract_group_value(middle, group)
                    best_b = max(range(1, n_val), key=lambda b: bct[a][b])
                    if bct[a][best_b] > 0:
                        gamma = sum((1 << bit) for k, bit in enumerate(group) if (best_b >> k) & 1)
                        candidates.append(apply_linear(spec, gamma))
            for cand in candidates[:4]:
                trial = spn_search(
                    spec, lower_rounds, objective=objective, timeout=timeout,
                    workers=workers, input_diff=cand,
                )
                if trial.trail:
                    chk = verify_bct_switch(spec, middle, int(trial.input_diff, 16))
                    if chk.get("ok"):
                        lower = trial
                        lower_in = int(trial.input_diff, 16)
                        bct_check = chk
                        break
        if not bct_check.get("ok"):
            raise RuntimeError(f"{spec.name}: 1-round BCT switch failed: {bct_check.get('message')}")
        p = float(upper.probability_log2)
        q = float(lower.probability_log2)
        r_log2 = float(bct_check["bct_log2"])
        boomerang = 2.0 * (p + q) + r_log2
        quartets = -boomerang
        data = quartets + 2.0
        verification = {
            "upper": spn_verify(spec, upper.trail, upper_rounds),
            "bct_switch": bct_check,
            "lower": spn_verify(spec, lower.trail, lower_rounds),
        }
        ok = bool(
            verification["upper"].get("ok")
            and bct_check.get("ok")
            and verification["lower"].get("ok")
        )
        return BoomerangEstimate(
            cipher=spec.name,
            upper_rounds=upper_rounds,
            lower_rounds=lower_rounds,
            total_rounds=upper_rounds + 1 + lower_rounds,
            upper_probability_log2=round(p, 6),
            lower_probability_log2=round(q, 6),
            boomerang_log2=round(boomerang, 6),
            quartets_log2=round(quartets, 6),
            data_log2=round(data, 6),
            middle_diff=f"{middle:0{width}x} -[BCT:{r_log2:.2f}]-> {lower_in:0{width}x}",
            input_diff=upper.input_diff,
            output_diff=lower.output_diff,
            upper_trail=upper.trail,
            lower_trail=lower.trail,
            verification=verification,
            verified=ok,
            assumptions=[
                "1-round BCT sandwich (Cid et al., EUROCRYPT 2018): E0 + Em(BCT) + E1",
                f"quartet probability = p^2 * r * q^2 (r_log2 = {r_log2:.4f})",
                "quartets = 2^(-boomerang_log2); data adds log2(4)=2",
                "independent trails assumed; empirical quartet sampling not performed here",
            ],
        )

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
        middle_diff=f"{middle:0{width}x}",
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
             objective: str = "weight", middle_rounds: int = 0,
             joint: bool = True) -> BoomerangEstimate:
    from .spn_ciphers import ALL_SPN_SPECS

    spec = ALL_SPN_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(f"boomerang planner supports {sorted(ALL_SPN_SPECS)}, not {cipher!r}")
    return plan(spec, upper_rounds, lower_rounds,
                timeout=timeout, workers=workers, objective=objective,
                middle_rounds=middle_rounds, joint=joint)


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
