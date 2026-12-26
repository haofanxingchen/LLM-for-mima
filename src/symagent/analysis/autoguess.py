"""Autoguess-inspired CP-SAT Guess-and-Determine & Key-Bridge solver.

Borrowed from Hosein Hadipour & Maria Eichlseder's *Autoguess* (ACNS 2021):
given a system of algebraic/state relations (symmetric/bijective relations
where any k-1 variables determine the remaining one, and/or directed one-way
relations ``inputs -> output``), finds a **minimum-cardinality guess basis**
that determines all target variables within ``max_steps`` propagation rounds,
and independently replays forward propagation to verify the deduction chain.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ortools.sat.python import cp_model


def _expand_rules(relations: Sequence[Dict[str, Any]]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Expand symmetric and directed relations into atomic deduction rules."""
    var_set: set = set()
    rules: List[Dict[str, Any]] = []
    for idx, rel in enumerate(relations):
        name = str(rel.get("name") or f"rel_{idx}")
        if "vars" in rel and rel.get("symmetric", True):
            vs = [str(v).strip() for v in rel["vars"] if str(v).strip()]
            var_set.update(vs)
            if len(vs) < 2:
                continue
            for target in vs:
                premises = [u for u in vs if u != target]
                rules.append({
                    "id": f"{name}->{target}",
                    "relation": name,
                    "premises": premises,
                    "target": target,
                })
        elif "inputs" in rel and "output" in rel:
            ins = [str(v).strip() for v in rel["inputs"] if str(v).strip()]
            out = str(rel["output"]).strip()
            var_set.update(ins)
            if out:
                var_set.add(out)
                rules.append({
                    "id": f"{name}->{out}",
                    "relation": name,
                    "premises": ins,
                    "target": out,
                })
    return sorted(var_set), rules


def verify_guess_basis(
    relations: Sequence[Dict[str, Any]],
    guess_basis: Sequence[str],
    *,
    known: Sequence[str] = (),
    targets: Optional[Sequence[str]] = None,
    max_steps: int = 16,
) -> Dict[str, Any]:
    """Independently replay forward propagation from ``known | guess_basis``."""
    all_vars, rules = _expand_rules(relations)
    target_set = set(str(v) for v in (targets if targets is not None else all_vars))
    determined = set(str(v) for v in known) | set(str(v) for v in guess_basis)
    trace: List[Dict[str, Any]] = []

    for step in range(1, max_steps + 1):
        new_in_step: List[Dict[str, Any]] = []
        newly_determined: set = set()
        for rule in rules:
            tgt = rule["target"]
            if tgt in determined or tgt in newly_determined:
                continue
            if all(p in determined for p in rule["premises"]):
                newly_determined.add(tgt)
                new_in_step.append({
                    "step": step,
                    "relation": rule["relation"],
                    "premises": rule["premises"],
                    "deduced": tgt,
                })
        if not newly_determined:
            break
        determined |= newly_determined
        trace.extend(new_in_step)
        if target_set.issubset(determined):
            break

    missing = sorted(target_set - determined)
    return {
        "ok": len(missing) == 0,
        "determined_count": len(determined),
        "target_count": len(target_set),
        "missing_targets": missing,
        "steps_used": max((item["step"] for item in trace), default=0),
        "trace": trace,
    }


def solve_guess_and_determine(
    relations: Sequence[Dict[str, Any]],
    *,
    known: Sequence[str] = (),
    targets: Optional[Sequence[str]] = None,
    max_steps: int = 10,
    weights: Optional[Dict[str, int]] = None,
    timeout: float = 30.0,
    workers: int = 4,
) -> Dict[str, Any]:
    """Find a minimum-cost guess basis using OR-Tools CP-SAT."""
    t0 = time.time()
    all_vars, rules = _expand_rules(relations)
    known_set = {str(v) for v in known}
    all_vars = sorted(set(all_vars) | known_set | ({str(v) for v in targets} if targets else set()))
    target_list = sorted({str(v) for v in targets}) if targets else list(all_vars)
    if not all_vars:
        raise ValueError("relations produced no variables")

    model = cp_model.CpModel()
    steps = max(1, int(max_steps))
    k: Dict[Tuple[int, str], Any] = {}
    for t in range(steps + 1):
        for v in all_vars:
            k[(t, v)] = model.NewBoolVar(f"k_{t}_{v}")

    for v in known_set:
        model.Add(k[(0, v)] == 1)

    rules_by_target: Dict[str, List[int]] = {v: [] for v in all_vars}
    for r_idx, rule in enumerate(rules):
        rules_by_target.setdefault(rule["target"], []).append(r_idx)

    for t in range(steps):
        fire: Dict[int, Any] = {}
        for r_idx, rule in enumerate(rules):
            f = model.NewBoolVar(f"f_{t}_{r_idx}")
            for p in rule["premises"]:
                model.Add(f <= k[(t, p)])
            fire[r_idx] = f
        for v in all_vars:
            model.Add(k[(t + 1, v)] >= k[(t, v)])
            incoming = [fire[r_idx] for r_idx in rules_by_target.get(v, [])]
            if incoming:
                model.Add(k[(t + 1, v)] <= k[(t, v)] + sum(incoming))
            else:
                model.Add(k[(t + 1, v)] == k[(t, v)])

    for v in target_list:
        model.Add(k[(steps, v)] == 1)

    guess_candidates = [v for v in all_vars if v not in known_set]
    w_map = {str(key): int(val) for key, val in (weights or {}).items()}
    model.Minimize(sum(w_map.get(v, 1) * k[(0, v)] for v in guess_candidates))

    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    code = solver.Solve(model)
    status = solver.StatusName(code).lower()
    elapsed = round(time.time() - t0, 4)

    if code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return {
            "status": status,
            "verified": False,
            "guess_basis": [],
            "guess_count": None,
            "solve_seconds": elapsed,
        }

    guess_basis = [v for v in guess_candidates if solver.Value(k[(0, v)])]
    guess_cost = sum(w_map.get(v, 1) for v in guess_basis)
    verification = verify_guess_basis(
        relations, guess_basis, known=known, targets=target_list, max_steps=steps,
    )
    return {
        "method": "guess-and-determine",
        "status": status,
        "guess_basis": guess_basis,
        "guess_count": len(guess_basis),
        "guess_cost": guess_cost,
        "known_count": len(known_set),
        "variable_count": len(all_vars),
        "relation_count": len(relations),
        "steps_used": verification["steps_used"],
        "deduction_trace": verification["trace"],
        "verification": verification,
        "verified": bool(verification["ok"]),
        "solve_seconds": elapsed,
    }
