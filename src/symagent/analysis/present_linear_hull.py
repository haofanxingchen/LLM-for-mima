"""Linear trail clustering estimate for PRESENT."""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional

from ortools.sat.python import cp_model

from . import present_linear


def _block_trail(model, result) -> bool:
    literals = []
    for entry in result.get("trail") or []:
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


def enumerate_trails(rounds: int, input_mask: int, output_mask: int,
                     max_trails: int = 8, timeout: float = 60.0,
                     workers: int = 8, same_weight: bool = False) -> List[Dict[str, Any]]:
    model = present_linear.PresentLinearCPSATModel(
        rounds=rounds,
        objective="weight",
        input_mask=input_mask,
        output_mask=output_mask,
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
        result = present_linear._extract(solver, model, time.time() - started, solver.StatusName(st))
        verification = present_linear.verify_trail(result["trail"])
        if not verification.get("ok"):
            break
        result["verification"] = verification
        result["verified"] = True
        result["correlation_log2"] = verification["correlation_log2"]
        result["correlation_sign"] = verification["correlation_sign"]
        result["probability_log2"] = verification["correlation_log2"]
        result["active_sboxes"] = verification["active_sboxes"]
        trails.append(result)
        if same_weight:
            if not _block_trail(model, result):
                break
        else:
            current = int(round(solver.ObjectiveValue()))
            model.model.Add(model.objective_expr >= current + 1)
    return trails


def scan_endpoints(rounds: int, attempts: int = 3, max_trails: int = 20,
                   timeout: float = 60.0, workers: int = 8,
                   same_weight: bool = True) -> Dict[str, Any]:
    """Run same-weight clustering from several optimal endpoints.

    CP-SAT can return different optimal endpoints; the clustering gap depends
    on that endpoint.  This is a bounded search, not a complete endpoint
    enumeration.
    """
    candidates: List[Dict[str, Any]] = []
    best: Optional[Dict[str, Any]] = None
    for _ in range(max(1, min(int(attempts), 10))):
        result = estimate(rounds, max_trails=max_trails, timeout=timeout,
                          workers=workers, same_weight=True)
        candidates.append(result)
        if not result.get("ok"):
            continue
        gap = result.get("gap_sq_vs_best")
        if best is None or (gap is not None and (best.get("gap_sq_vs_best") is None
                                                 or gap > best["gap_sq_vs_best"])):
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
    best = present_linear.search(rounds, timeout=timeout, workers=workers)
    if not best.get("trail"):
        return {"ok": False, "message": best.get("message") or "no trail", "best": best}
    trails = enumerate_trails(
        rounds,
        int(best["input_mask"], 16),
        int(best["output_mask"], 16),
        max_trails=max_trails,
        timeout=timeout,
        workers=workers,
        same_weight=same_weight,
    )
    if not trails:
        return {"ok": False, "message": "enumeration returned no trail", "best": best}
    signed = sum(
        int(t.get("correlation_sign", 1)) * (2.0 ** float(t["correlation_log2"]))
        for t in trails
    )
    sq = sum(2.0 ** (2.0 * float(t["correlation_log2"])) for t in trails)
    log2_sq = math.log2(sq) if sq > 0 else None
    log2_signed = math.log2(abs(signed)) if signed else None
    best_corr = float(trails[0]["correlation_log2"])
    return {
        "ok": True,
        "cipher": "present",
        "method": "linear",
        "rounds": rounds,
        "input_mask": best["input_mask"],
        "output_mask": best["output_mask"],
        "best_correlation_log2": best_corr,
        "trail_count": len(trails),
        "log2_sum_squares": round(log2_sq, 6) if log2_sq is not None else None,
        "log2_signed_sum": round(log2_signed, 6) if log2_signed is not None else None,
        "gap_sq_vs_best": round(log2_sq - 2.0 * best_corr, 6) if log2_sq is not None else None,
        "trails": trails,
        "note": ("same-weight blocking enumeration; squared-correlation sum is heuristic"
                 if same_weight else
                 "distinct-weight enumeration; squared-correlation sum is heuristic, not full hull"),
    }
