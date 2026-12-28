"""Generic Differential & Linear Hull Clustering Engine for all unified SPN ciphers.

Uses OR-Tools CP-SAT with exact selector solution-blocking clauses to enumerate
multiple distinct trails sharing fixed input/output endpoints (differential
hull lower bound ``log2(sum p_i)`` and linear hull squared-correlation potential
``log2(sum c_i^2)`` + signed correlation sum), with independent verification of
every single enumerated trail.

Automatically supports every SPN descriptor in ``spn_ciphers.ALL_SPN_SPECS``
(currently 14+ ciphers: PRESENT, GIFT, RECTANGLE, SKINNY, LED, MIDORI, PRINCE,
MANTIS, QARMA-64, CRAFT, NOEKEON, Serpent-S0, GIFTb-128 / GIFT-COFB, PHOTON-144).
"""
from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional

from ortools.sat.python import cp_model

from . import spn, spn_ciphers


def _resolve_spec(cipher: str) -> spn.SpnSpec:
    spec = spn_ciphers.ALL_SPN_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(
            f"spn_hull supports {sorted(spn_ciphers.ALL_SPN_SPECS)}, not {cipher!r}"
        )
    return spec


def _block_diff_trail(model: spn.SpnCPSATModel, trail: List[Dict[str, Any]]) -> bool:
    literals = []
    for entry in trail:
        r = int(entry["round"]) - 1
        for sb in entry.get("sboxes") or []:
            sel = model.selectors.get((r, int(sb["index"]), int(sb["din"]), int(sb["dout"])))
            if sel is not None:
                literals.append(sel.Not())
    if not literals:
        return False
    model.model.AddBoolOr(literals)
    return True


def _block_linear_trail(model: spn.SpnLinearCPSATModel, trail: List[Dict[str, Any]]) -> bool:
    literals = []
    for entry in trail:
        r = int(entry["round"]) - 1
        for sb in entry.get("sboxes") or []:
            u = int(sb.get("din", sb.get("u", 0)))
            v = int(sb.get("dout", sb.get("v", 0)))
            sel = model.selectors.get((r, int(sb["index"]), u, v))
            if sel is not None:
                literals.append(sel.Not())
    if not literals:
        return False
    model.model.AddBoolOr(literals)
    return True


def enumerate_diff_trails(
    cipher: str,
    rounds: int,
    input_diff: int,
    output_diff: int,
    *,
    max_trails: int = 12,
    timeout: float = 30.0,
    workers: int = 4,
    same_weight: bool = True,
) -> List[Dict[str, Any]]:
    """Enumerate verified differential trails connecting fixed endpoints."""
    spec = _resolve_spec(cipher)
    model = spn.SpnCPSATModel(
        spec, rounds, objective="weight", input_diff=input_diff, output_diff=output_diff
    )
    solver = cp_model.CpSolver()
    solver.parameters.num_search_workers = max(1, int(workers))
    trails: List[Dict[str, Any]] = []
    started = time.time()
    for _ in range(max(1, int(max_trails))):
        rem = float(timeout) - (time.time() - started)
        if rem <= 0.2:
            break
        solver.parameters.max_time_in_seconds = rem
        st = solver.Solve(model.model)
        if st not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
            break
        res = spn._extract(solver, model, solver.StatusName(st).lower(), round(time.time() - started, 4))
        ver = spn.verify_trail(spec, res.trail, rounds)
        if not ver.get("ok"):
            break
        res.verification = ver
        res.verified = True
        res.probability_log2 = ver["probability_log2"]
        res.active_sboxes = ver["active_sboxes"]
        trails.append(res.as_dict())
        if same_weight:
            if not _block_diff_trail(model, res.trail):
                break
        else:
            cur = int(round(solver.ObjectiveValue()))
            model.model.Add(model.objective_expr >= cur + 1)
    return trails


def estimate_diff_hull(
    cipher: str,
    rounds: int,
    *,
    input_diff: Optional[int] = None,
    output_diff: Optional[int] = None,
    max_trails: int = 12,
    timeout: float = 30.0,
    workers: int = 4,
    same_weight: bool = True,
) -> Dict[str, Any]:
    """Compute a verified lower bound on the differential hull probability for any SPN cipher."""
    spec = _resolve_spec(cipher)
    t0 = time.time()
    if input_diff is None or output_diff is None:
        best = spn.search(spec, rounds, timeout=timeout, workers=workers)
        if not best.trail or not best.input_diff or not best.output_diff:
            return {
                "ok": False,
                "verified": False,
                "cipher": cipher.lower(),
                "method": "differential-hull",
                "rounds": rounds,
                "message": best.message or "no base differential trail found",
            }
        in_d = int(best.input_diff, 16)
        out_d = int(best.output_diff, 16)
    else:
        in_d = int(input_diff)
        out_d = int(output_diff)

    trails = enumerate_diff_trails(
        cipher, rounds, in_d, out_d,
        max_trails=max_trails, timeout=max(2.0, timeout - (time.time() - t0)),
        workers=workers, same_weight=same_weight,
    )
    if not trails:
        return {
            "ok": False,
            "verified": False,
            "cipher": cipher.lower(),
            "method": "differential-hull",
            "rounds": rounds,
            "message": "enumeration returned no verified differential trail",
        }
    best_log2 = max(float(t["probability_log2"]) for t in trails)
    # Numerically stable log2(sum(2**p_i))
    hull_log2 = best_log2 + math.log2(sum(2.0 ** (float(t["probability_log2"]) - best_log2) for t in trails))
    width = (spec.block_bits + 3) // 4
    return {
        "ok": True,
        "verified": True,
        "cipher": cipher.lower(),
        "spec_name": spec.name,
        "method": "differential-hull",
        "kind": "hull-lower-bound",
        "rounds": rounds,
        "input_diff": f"{in_d:0{width}x}",
        "output_diff": f"{out_d:0{width}x}",
        "best_log2": round(best_log2, 6),
        "best_active": trails[0]["active_sboxes"],
        "trail_count": len(trails),
        "log2_lower_bound": round(hull_log2, 6),
        "gap_log2": round(hull_log2 - best_log2, 6),
        "trails": trails,
        "solve_seconds": round(time.time() - t0, 4),
        "note": (
            "solution-blocking CP-SAT enumeration; verified lower bound on true differential hull probability"
            if same_weight else
            "distinct-weight CP-SAT enumeration; verified lower bound on true differential hull probability"
        ),
    }


def enumerate_linear_trails(
    cipher: str,
    rounds: int,
    input_mask: int,
    output_mask: int,
    *,
    max_trails: int = 12,
    timeout: float = 30.0,
    workers: int = 4,
    same_weight: bool = True,
) -> List[Dict[str, Any]]:
    """Enumerate verified linear trails connecting fixed input/output masks."""
    spec = _resolve_spec(cipher)
    model = spn.SpnLinearCPSATModel(
        spec, rounds, objective="weight", input_mask=input_mask, output_mask=output_mask
    )
    solver = cp_model.CpSolver()
    solver.parameters.num_search_workers = max(1, int(workers))
    trails: List[Dict[str, Any]] = []
    started = time.time()
    for _ in range(max(1, int(max_trails))):
        rem = float(timeout) - (time.time() - started)
        if rem <= 0.2:
            break
        solver.parameters.max_time_in_seconds = rem
        st = solver.Solve(model.model)
        if st not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
            break
        res = spn._extract_linear(solver, model, solver.StatusName(st).lower(), round(time.time() - started, 4))
        ver = spn.verify_linear_trail(spec, res.trail, rounds)
        if not ver.get("ok"):
            break
        res.verification = ver
        res.verified = True
        res.probability_log2 = ver["correlation_log2"]
        res.active_sboxes = ver["active_sboxes"]
        d = res.as_dict()
        d["correlation_sign"] = ver.get("correlation_sign", 1)
        trails.append(d)
        if same_weight:
            if not _block_linear_trail(model, res.trail):
                break
        else:
            cur = int(round(solver.ObjectiveValue()))
            model.model.Add(model.objective_expr >= cur + 1)
    return trails


def estimate_linear_hull(
    cipher: str,
    rounds: int,
    *,
    input_mask: Optional[int] = None,
    output_mask: Optional[int] = None,
    max_trails: int = 12,
    timeout: float = 30.0,
    workers: int = 4,
    same_weight: bool = True,
) -> Dict[str, Any]:
    """Compute a verified squared-correlation linear hull potential lower bound for any SPN cipher."""
    spec = _resolve_spec(cipher)
    t0 = time.time()
    if input_mask is None or output_mask is None:
        best = spn.search_linear(spec, rounds, timeout=timeout, workers=workers)
        if not best.trail or not best.input_diff or not best.output_diff:
            return {
                "ok": False,
                "verified": False,
                "cipher": cipher.lower(),
                "method": "linear-hull",
                "rounds": rounds,
                "message": best.message or "no base linear trail found",
            }
        in_m = int(best.input_diff, 16)
        out_m = int(best.output_diff, 16)
    else:
        in_m = int(input_mask)
        out_m = int(output_mask)

    trails = enumerate_linear_trails(
        cipher, rounds, in_m, out_m,
        max_trails=max_trails, timeout=max(2.0, timeout - (time.time() - t0)),
        workers=workers, same_weight=same_weight,
    )
    if not trails:
        return {
            "ok": False,
            "verified": False,
            "cipher": cipher.lower(),
            "method": "linear-hull",
            "rounds": rounds,
            "message": "enumeration returned no verified linear trail",
        }
    best_corr = max(float(t["correlation_log2"]) for t in trails)
    log2_sq = 2.0 * best_corr + math.log2(
        sum(2.0 ** (2.0 * (float(t["correlation_log2"]) - best_corr)) for t in trails)
    )
    signed_sum = sum(
        int(t.get("correlation_sign", 1)) * (2.0 ** (float(t["correlation_log2"]) - best_corr))
        for t in trails
    )
    log2_signed = (best_corr + math.log2(abs(signed_sum))) if abs(signed_sum) > 1e-15 else None
    width = (spec.block_bits + 3) // 4
    return {
        "ok": True,
        "verified": True,
        "cipher": cipher.lower(),
        "spec_name": spec.name,
        "method": "linear-hull",
        "kind": "hull-lower-bound",
        "rounds": rounds,
        "input_mask": f"{in_m:0{width}x}",
        "output_mask": f"{out_m:0{width}x}",
        "best_correlation_log2": round(best_corr, 6),
        "trail_count": len(trails),
        "log2_sum_squares": round(log2_sq, 6),
        "log2_signed_sum": round(log2_signed, 6) if log2_signed is not None else None,
        "gap_sq_vs_best": round(log2_sq - 2.0 * best_corr, 6),
        "trails": trails,
        "solve_seconds": round(time.time() - t0, 4),
        "note": "solution-blocking CP-SAT linear hull potential (sum c_i^2) and signed correlation estimate",
    }
