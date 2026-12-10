"""Differential trail clustering estimate for GIFT-64.

This is deliberately labelled an estimate: it enumerates one trail per distinct
integer weight, not every trail of the same weight.  The summed probability is
therefore a lower bound on the true hull probability, useful for comparing the
best trail with a small cluster of weaker trails.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional, Optional

from ortools.sat.python import cp_model

from . import gift_diff


def _block_trail(model, result) -> bool:
    literals = []
    for entry in result.trail:
        for sbox in entry.get("sboxes") or []:
            selector = model.selectors.get(
                (entry["round"] - 1, sbox.get("index"), sbox.get("din"), sbox.get("dout"))
            )
            if selector is not None:
                literals.append(selector.Not())
    if not literals:
        return False
    model.model.AddBoolOr(literals)
    return True


def enumerate_trails(rounds: int, input_diff: int, output_diff: int,
                     max_trails: int = 8, timeout: float = 60.0,
                     workers: int = 8, same_weight: bool = False) -> List[Dict[str, Any]]:
    model = gift_diff.GiftCPSATModel(
        rounds=rounds,
        objective="weight",
        input_diff=input_diff,
        output_diff=output_diff,
    )
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = timeout
    solver.parameters.num_search_workers = workers
    trails: List[Dict[str, Any]] = []
    started = time.time()
    for _ in range(max_trails):
        if time.time() - started > timeout:
            break
        st = solver.Solve(model.model)
        if st not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
            break
        try:
            result = gift_diff._extract(solver, model, time.time() - started, solver.StatusName(st))
            verification = gift_diff.verify_trail(result.trail)
        except Exception:
            break
        if not verification.get("ok"):
            break
        result.verification = verification
        result.verified = True
        result.probability_log2 = verification["probability_log2"]
        trails.append(result.as_dict())
        if same_weight:
            if not _block_trail(model, result):
                break
        else:
            current = int(round(solver.ObjectiveValue()))
            model.model.Add(model.objective_expr >= current + 1)
    return trails


def scan_endpoints(rounds: int, attempts: int = 3, max_trails: int = 8,
                   timeout: float = 60.0, workers: int = 8,
                   same_weight: bool = False) -> Dict[str, Any]:
    candidates: List[Dict[str, Any]] = []
    best: Optional[Dict[str, Any]] = None
    for _ in range(max(1, min(int(attempts), 10))):
        result = estimate(rounds, max_trails=max_trails, timeout=timeout,
                          workers=workers, same_weight=same_weight)
        candidates.append(result)
        if not result.get("ok"):
            continue
        gap = result.get("gap_log2")
        if best is None or (gap is not None and (best.get("gap_log2") is None
                                                 or gap > best["gap_log2"])):
            best = result
    if best is None:
        return {"ok": False, "message": "no endpoint produced a trail",
                "attempts": candidates}
    best = dict(best)
    best["attempts"] = len(candidates)
    best["endpoint_scan"] = True
    best["note"] = (best.get("note") or "") + f"; endpoint scan attempts={len(candidates)}"
    return best


def estimate(rounds: int, max_trails: int = 8, timeout: float = 60.0,
             workers: int = 8, same_weight: bool = False) -> Dict[str, Any]:
    best = gift_diff.search(rounds, timeout=timeout, workers=workers)
    if not best.trail or not best.input_diff or not best.output_diff:
        return {"ok": False, "message": best.message or "no trail", "best": best.as_dict()}
    trails = enumerate_trails(
        rounds,
        int(best.input_diff, 16),
        int(best.output_diff, 16),
        max_trails=max_trails,
        timeout=timeout,
        workers=workers,
        same_weight=same_weight,
    )
    if not trails:
        return {"ok": False, "message": "enumeration returned no trail", "best": best.as_dict()}
    probs = [2.0 ** float(t["probability_log2"]) for t in trails]
    log2_hull = math.log2(sum(probs))
    return {
        "ok": True,
        "cipher": "gift",
        "rounds": rounds,
        "input_diff": best.input_diff,
        "output_diff": best.output_diff,
        "best_log2": trails[0]["probability_log2"],
        "best_active": trails[0]["active_sboxes"],
        "trail_count": len(trails),
        "log2_lower_bound": round(log2_hull, 6),
        "gap_log2": round(log2_hull - float(trails[0]["probability_log2"]), 6),
        "trails": trails,
        "note": ("same-weight blocking enumeration; lower bound on the true hull probability"
                 if same_weight else
                 "distinct-weight enumeration; lower bound on the true hull probability"),
    }
