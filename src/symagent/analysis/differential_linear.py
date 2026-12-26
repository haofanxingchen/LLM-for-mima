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

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from ortools.sat.python import cp_model

from .boomerang import _add_linear_layer, _add_xor_parity, _bits_to_int
from .spn import (
    SpnSpec,
    apply_inverse_transpose,
    build_ddt,
    build_dlct,
    build_lat,
    search as spn_search,
    search_linear,
    verify_linear_trail,
    verify_trail,
)


def _add_linear_transpose_layer(model: cp_model.CpModel, spec: SpnSpec,
                                out_mask_bits: List[Any], in_mask_bits: List[Any],
                                prefix: str) -> None:
    """Enforce ``in_mask = L^T(out_mask)``."""
    for j, mask in enumerate(spec.linear_transpose_rows):
        src = [out_mask_bits[i] for i in range(spec.block_bits) if (mask >> i) & 1]
        _add_xor_parity(model, src, in_mask_bits[j], f"{prefix}_{j}")


def joint_dlct_search(spec: SpnSpec, differential_rounds: int, linear_rounds: int,
                      timeout: float = 60.0, workers: int = 8) -> DifferentialLinearEstimate:
    """Globally optimal 1-round DLCT differential-linear search via a single joint CP-SAT model.

    Simultaneously optimizes ``weight(E0_DDT) + weight(Em_DLCT) + weight(E2_LAT)``
    over ``differential_rounds + 1 + linear_rounds`` rounds.
    """
    if differential_rounds < 1 or linear_rounds < 1:
        raise ValueError("differential_rounds and linear_rounds must be >= 1")
    SCALE = 1000
    n = 1 << spec.sbox_bits
    half = n // 2
    width = (spec.block_bits + 3) // 4
    ddt = build_ddt(spec.sbox)
    dlct = build_dlct(spec.sbox)
    lat = build_lat(spec.sbox)

    ddt_transitions: List[Tuple[int, int, int]] = []
    for a in range(n):
        for b in range(n):
            if ddt[a][b] > 0:
                ddt_transitions.append((a, b, int(round(-math.log2(ddt[a][b] / float(n)) * SCALE))))

    dlct_transitions: List[Tuple[int, int, int]] = []
    for a in range(n):
        for b in range(n):
            if dlct[a][b] != 0:
                dlct_transitions.append((a, b, int(round(-math.log2(abs(dlct[a][b]) / float(half)) * SCALE))))

    lat_transitions: List[Tuple[int, int, int]] = []
    for u in range(n):
        for v in range(n):
            if lat[u][v] != 0:
                lat_transitions.append((u, v, int(round(-math.log2(abs(lat[u][v]) / float(n)) * SCALE))))

    model = cp_model.CpModel()
    bits = spec.block_bits
    d_in = [[model.NewBoolVar(f"di_{r}_{i}") for i in range(bits)] for r in range(differential_rounds + 1)]
    d_out = [[model.NewBoolVar(f"do_{r}_{i}") for i in range(bits)] for r in range(differential_rounds)]
    m_mask = [model.NewBoolVar(f"mm_{i}") for i in range(bits)]
    l_in = [[model.NewBoolVar(f"li_{r}_{i}") for i in range(bits)] for r in range(linear_rounds + 1)]
    l_out = [[model.NewBoolVar(f"lo_{r}_{i}") for i in range(bits)] for r in range(linear_rounds)]

    model.AddBoolOr(d_in[0])
    model.AddBoolOr(l_in[0])

    obj_terms = []
    # E0 DDT + linear
    for r in range(differential_rounds):
        for cell, group in enumerate(spec.groups_resolved):
            sels = []
            for a, b, w in ddt_transitions:
                s = model.NewBoolVar(f"ds_{r}_{cell}_{a}_{b}")
                sels.append(s)
                for k, bit in enumerate(group):
                    model.Add(d_in[r][bit] == ((a >> k) & 1)).OnlyEnforceIf(s)
                    model.Add(d_out[r][bit] == ((b >> k) & 1)).OnlyEnforceIf(s)
                if w:
                    obj_terms.append(w * s)
            model.AddExactlyOne(sels)
        _add_linear_layer(model, spec, d_out[r], d_in[r + 1], f"dl_{r}")

    # Em 1-round DLCT: d_in[diff_rounds] -> m_mask, where m_mask = L^T(l_in[0])
    for cell, group in enumerate(spec.groups_resolved):
        sels = []
        for a, b, w in dlct_transitions:
            s = model.NewBoolVar(f"ms_{cell}_{a}_{b}")
            sels.append(s)
            for k, bit in enumerate(group):
                model.Add(d_in[differential_rounds][bit] == ((a >> k) & 1)).OnlyEnforceIf(s)
                model.Add(m_mask[bit] == ((b >> k) & 1)).OnlyEnforceIf(s)
            if w:
                obj_terms.append(w * s)
        model.AddExactlyOne(sels)
    _add_linear_transpose_layer(model, spec, l_in[0], m_mask, "mlt")

    # E2 LAT + L^T (l_out[r] = L^T(l_in[r+1]))
    for r in range(linear_rounds):
        for cell, group in enumerate(spec.groups_resolved):
            sels = []
            for u, v, w in lat_transitions:
                s = model.NewBoolVar(f"ls_{r}_{cell}_{u}_{v}")
                sels.append(s)
                for k, bit in enumerate(group):
                    model.Add(l_in[r][bit] == ((u >> k) & 1)).OnlyEnforceIf(s)
                    model.Add(l_out[r][bit] == ((v >> k) & 1)).OnlyEnforceIf(s)
                if w:
                    obj_terms.append(w * s)
            model.AddExactlyOne(sels)
        _add_linear_transpose_layer(model, spec, l_in[r + 1], l_out[r], f"llt_{r}")

    model.Minimize(sum(obj_terms))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    code = solver.Solve(model)
    status = solver.StatusName(code).lower()
    if code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        raise RuntimeError(f"{spec.name}: joint DLCT CP-SAT returned {status}")

    diff_trail = []
    p = 0.0
    for r in range(differential_rounds):
        s_in = _bits_to_int(solver, d_in[r])
        s_out = _bits_to_int(solver, d_out[r])
        s_lin = _bits_to_int(solver, d_in[r + 1])
        sboxes = []
        for idx, group in enumerate(spec.groups_resolved):
            din = _extract_group_value(s_in, group)
            dout = _extract_group_value(s_out, group)
            if din or dout:
                p += math.log2(ddt[din][dout] / float(n))
                sboxes.append({"index": idx, "din": din, "dout": dout})
        diff_trail.append({
            "round": r + 1,
            "input_diff": f"{s_in:0{width}x}",
            "after_sbox": f"{s_out:0{width}x}",
            "after_linear": f"{s_lin:0{width}x}",
            "sboxes": sboxes,
        })

    lin_trail = []
    c = 0.0
    for r in range(linear_rounds):
        m_in = _bits_to_int(solver, l_in[r])
        m_out = _bits_to_int(solver, l_out[r])
        m_lin = _bits_to_int(solver, l_in[r + 1])
        sboxes = []
        for idx, group in enumerate(spec.groups_resolved):
            u = _extract_group_value(m_in, group)
            v = _extract_group_value(m_out, group)
            if u or v:
                c += math.log2(abs(lat[u][v]) / float(n))
                sboxes.append({"index": idx, "u": u, "v": v})
        lin_trail.append({
            "round": r + 1,
            "input_mask": f"{m_in:0{width}x}",
            "after_sbox": f"{m_out:0{width}x}",
            "after_linear": f"{m_lin:0{width}x}",
            "sboxes": sboxes,
        })

    middle = _bits_to_int(solver, d_in[differential_rounds])
    lin_in = _bits_to_int(solver, l_in[0])
    dlct_check = verify_dlct_switch(spec, middle, lin_in)
    r_log2 = float(dlct_check.get("dlct_corr_log2", 0.0))
    dl = p + r_log2 + c
    data = -2.0 * dl
    verification = {
        "differential": verify_trail(spec, diff_trail, differential_rounds),
        "dlct_switch": dlct_check,
        "linear": verify_linear_trail(spec, lin_trail, linear_rounds),
        "solver_status": status,
        "joint_cpsat": True,
    }
    ok = bool(
        verification["differential"].get("ok")
        and dlct_check.get("ok")
        and verification["linear"].get("ok")
    )
    return DifferentialLinearEstimate(
        cipher=spec.name,
        differential_rounds=differential_rounds,
        linear_rounds=linear_rounds,
        total_rounds=differential_rounds + 1 + linear_rounds,
        differential_log2=round(p, 6),
        linear_correlation_log2=round(c, 6),
        dl_correlation_log2=round(dl, 6),
        dl_bias_log2=round(dl - 1.0, 6),
        data_log2=round(data, 6),
        middle_diff=f"{middle:0{width}x} -[DLCT:{r_log2:.2f}]-> {lin_in:0{width}x}",
        input_diff=diff_trail[0]["input_diff"],
        output_mask=lin_trail[-1]["after_linear"],
        differential_trail=diff_trail,
        linear_trail=lin_trail,
        verification=verification,
        verified=ok,
        assumptions=[
            f"Joint CP-SAT ({status}) 1-round DLCT middle layer (Bar-On et al., EUROCRYPT 2019): E0 + Em(DLCT) + E2",
            f"DL correlation ~= p * |r_dlct| * c (r_dlct_log2 = {r_log2:.4f})",
            "DL bias = correlation / 2; data pairs ~ 1 / correlation^2",
            "independent trails assumed; empirical pair sampling not performed here",
        ],
    )


def _apply_linear_transpose(spec: SpnSpec, mask: int) -> int:
    out = 0
    for j, row in enumerate(spec.linear_transpose_rows):
        if (row & mask).bit_count() & 1:
            out |= 1 << j
    return out


def _extract_group_value(state: int, group: tuple[int, ...]) -> int:
    val = 0
    for k, bit in enumerate(group):
        if (state >> bit) & 1:
            val |= 1 << k
    return val


def verify_dlct_switch(spec: SpnSpec, diff_out: int, lin_in_mask: int) -> Dict[str, Any]:
    """Independently compute 1-round DLCT middle correlation for E_m = L o S."""
    dlct = build_dlct(spec.sbox)
    half = 1 << (spec.sbox_bits - 1)
    sbox_out_mask = _apply_linear_transpose(spec, lin_in_mask)
    log2_corr = 0.0
    sign = 1
    active_switches = []
    for idx, group in enumerate(spec.groups_resolved):
        a = _extract_group_value(diff_out, group)
        b = _extract_group_value(sbox_out_mask, group)
        entry = dlct[a][b]
        if entry == 0:
            return {
                "ok": False,
                "message": f"DLCT[{a}][{b}] == 0 at S-box {idx} (zero correlation)",
                "sbox_index": idx,
                "a": a,
                "b": b,
            }
        if entry < 0:
            sign = -sign
        corr_log2 = math.log2(abs(entry) / float(half))
        log2_corr += corr_log2
        if a != 0 and b != 0:
            active_switches.append({
                "index": idx, "a": a, "b": b, "dlct": entry,
                "corr_log2": round(corr_log2, 6),
            })
    return {
        "ok": True,
        "dlct_corr_log2": round(log2_corr, 6),
        "sign": sign,
        "active_switches": active_switches,
        "sbox_out_mask": f"{sbox_out_mask:0{(spec.block_bits + 3) // 4}x}",
    }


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
         objective: str = "weight", middle_rounds: int = 0,
         joint: bool = True) -> DifferentialLinearEstimate:
    if middle_rounds not in (0, 1):
        raise ValueError("middle_rounds must be 0 (basic) or 1 (DLCT middle round)")
    if middle_rounds == 1 and joint and objective == "weight":
        return joint_dlct_search(spec, differential_rounds, linear_rounds, timeout=timeout, workers=workers)
    width = (spec.block_bits + 3) // 4
    diff = spn_search(
        spec, differential_rounds, objective=objective, timeout=timeout, workers=workers
    )
    if not diff.trail:
        raise RuntimeError(f"{spec.name}: no differential trail")
    middle = int(diff.output_diff, 16)
    if middle_rounds == 1:
        lin = search_linear(
            spec, linear_rounds, objective=objective, timeout=timeout, workers=workers,
        )
        if not lin.trail:
            raise RuntimeError(f"{spec.name}: no linear trail for {linear_rounds} rounds")
        lin_in = int(lin.input_diff, 16)
        dlct_check = verify_dlct_switch(spec, middle, lin_in)
        if not dlct_check.get("ok"):
            dlct = build_dlct(spec.sbox)
            n_val = 1 << spec.sbox_bits
            candidates: List[int] = []
            for idx, group in enumerate(spec.groups_resolved):
                a = _extract_group_value(middle, group)
                if a == 0:
                    sbox_mask = 1 << group[0]
                    candidates.append(apply_inverse_transpose(spec, sbox_mask))
            if not candidates:
                for idx, group in enumerate(spec.groups_resolved):
                    a = _extract_group_value(middle, group)
                    best_b = max(range(1, n_val), key=lambda b: abs(dlct[a][b]))
                    if dlct[a][best_b] != 0:
                        sbox_mask = sum((1 << bit) for k, bit in enumerate(group) if (best_b >> k) & 1)
                        candidates.append(apply_inverse_transpose(spec, sbox_mask))
            for cand in candidates[:4]:
                trial = search_linear(
                    spec, linear_rounds, objective=objective, timeout=timeout,
                    workers=workers, input_mask=cand,
                )
                if trial.trail:
                    chk = verify_dlct_switch(spec, middle, int(trial.input_diff, 16))
                    if chk.get("ok"):
                        lin = trial
                        lin_in = int(trial.input_diff, 16)
                        dlct_check = chk
                        break
        if not dlct_check.get("ok"):
            raise RuntimeError(f"{spec.name}: 1-round DLCT switch failed: {dlct_check.get('message')}")
        p = float(diff.probability_log2)
        c = float(lin.probability_log2)
        r_log2 = float(dlct_check["dlct_corr_log2"])
        dl = p + r_log2 + c
        data = -2.0 * dl
        verification = {
            "differential": verify_trail(spec, diff.trail, differential_rounds),
            "dlct_switch": dlct_check,
            "linear": verify_linear_trail(spec, lin.trail, linear_rounds),
        }
        ok = bool(
            verification["differential"].get("ok")
            and dlct_check.get("ok")
            and verification["linear"].get("ok")
        )
        return DifferentialLinearEstimate(
            cipher=spec.name,
            differential_rounds=differential_rounds,
            linear_rounds=linear_rounds,
            total_rounds=differential_rounds + 1 + linear_rounds,
            differential_log2=round(p, 6),
            linear_correlation_log2=round(c, 6),
            dl_correlation_log2=round(dl, 6),
            dl_bias_log2=round(dl - 1.0, 6),
            data_log2=round(data, 6),
            middle_diff=f"{middle:0{width}x} -[DLCT:{r_log2:.2f}]-> {lin_in:0{width}x}",
            input_diff=diff.input_diff,
            output_mask=lin.output_diff,
            differential_trail=diff.trail,
            linear_trail=lin.trail,
            verification=verification,
            verified=ok,
            assumptions=[
                "1-round DLCT middle layer (Bar-On et al., EUROCRYPT 2019): E0 + Em(DLCT) + E2",
                f"DL correlation ~= p * |r_dlct| * c (r_dlct_log2 = {r_log2:.4f})",
                "DL bias = correlation / 2; data pairs ~ 1 / correlation^2",
                "independent trails assumed; empirical pair sampling not performed here",
            ],
        )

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
        middle_diff=f"{middle:0{width}x}",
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
             objective: str = "weight", middle_rounds: int = 0,
             joint: bool = True) -> DifferentialLinearEstimate:
    from .spn_ciphers import ALL_SPN_SPECS

    spec = ALL_SPN_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(f"differential-linear supports {sorted(ALL_SPN_SPECS)}, not {cipher!r}")
    return plan(spec, differential_rounds, linear_rounds,
                timeout=timeout, workers=workers, objective=objective,
                middle_rounds=middle_rounds, joint=joint)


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
