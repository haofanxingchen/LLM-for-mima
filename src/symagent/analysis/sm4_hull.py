"""SM4 differential trail clustering / hull lower-bound estimate.

This extends the CP-SAT characteristic search in :mod:`sm4_diff`: after the
best trail is found, its input/output differences are fixed and the exact
state sequence is blocked.  Re-solving yields additional trails for the same
endpoint pair, and the sum of their probabilities gives a clustering lower
bound (as in the PRESENT/GIFT hull modules).
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional

from . import sm4_diff


def _trail_states(trail: List[Dict[str, Any]], output_diff: str) -> List[int]:
    states = [int(entry["input_diff"], 16) for entry in trail]
    states.append(int(output_diff, 16))
    return states


def enumerate_trails(rounds: int, input_diff: int, output_diff: int,
                     max_trails: int = 8, timeout: float = 60.0,
                     workers: int = 8, same_weight: bool = True) -> List[Dict[str, Any]]:
    trails: List[Dict[str, Any]] = []
    blocked: List[List[int]] = []
    started = time.time()
    min_weight = 0.0
    for _ in range(max(1, int(max_trails))):
        remaining = timeout - (time.time() - started)
        if remaining <= 0:
            break
        result = sm4_diff.search(
            rounds,
            objective="weight",
            timeout=remaining,
            workers=workers,
            input_diff=input_diff,
            output_diff=output_diff,
            min_weight=min_weight,
            blocked_states=blocked,
        )
        if not result.trail or not result.input_diff or not result.output_diff:
            break
        verification = sm4_diff.verify_trail(result.trail)
        if not verification.get("ok"):
            break
        item = result.as_dict()
        item["verification"] = verification
        item["verified"] = True
        item["probability_log2"] = verification["probability_log2"]
        item["weight"] = verification["weight"]
        item["active_sboxes"] = verification["active_sboxes"]
        trails.append(item)
        blocked.append(_trail_states(result.trail, result.output_diff))
        if not same_weight:
            min_weight = max(min_weight, float(result.weight) + 0.001)
    return trails


def estimate(rounds: int, max_trails: int = 8, timeout: float = 60.0,
             workers: int = 8, same_weight: bool = True) -> Dict[str, Any]:
    best = sm4_diff.search(rounds, timeout=timeout, workers=workers)
    if not best.trail or not best.input_diff or not best.output_diff:
        return {"ok": False, "message": "no SM4 characteristic", "best": best.as_dict()}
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
        "cipher": "sm4",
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
