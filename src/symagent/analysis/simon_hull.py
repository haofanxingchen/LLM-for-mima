"""SIMON differential trail-clustering estimate.

Distinct-weight enumeration under a fixed input/output difference, using the
active-AND CP-SAT model.  This is a heuristic lower bound, not a complete hull.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional

from . import simon_diff


def _split(value: str, word_bits: int) -> tuple[int, int]:
    width = (word_bits + 3) // 4
    return int(value[:width], 16), int(value[width:], 16)


def scan_endpoints(rounds: int, attempts: int = 3, word_bits: int = 16,
                   max_trails: int = 4, timeout: float = 60.0,
                   workers: int = 8, variant: str | None = None,
                   same_weight: bool = False) -> Dict[str, Any]:
    candidates: List[Dict[str, Any]] = []
    best: Optional[Dict[str, Any]] = None
    for _ in range(max(1, min(int(attempts), 10))):
        result = estimate(rounds, word_bits=word_bits, max_trails=max_trails,
                          timeout=timeout, workers=workers, variant=variant)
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


def estimate(rounds: int, word_bits: int = 16, max_trails: int = 4,
             timeout: float = 60.0, workers: int = 8,
             variant: str | None = None) -> Dict[str, Any]:
    started = time.time()
    best = simon_diff.search(rounds, word_bits=word_bits, timeout=timeout,
                             workers=workers, variant=variant)
    if not best.trail:
        return {"ok": False, "message": "no trail", "best": best.as_dict()}
    dx, dy = _split(best.input_diff, word_bits)
    ox, oy = _split(best.output_diff, word_bits)
    trails: List[simon_diff.SimonTrail] = []
    min_weight = 0
    while len(trails) < max_trails and time.time() - started < timeout:
        remaining = max(1.0, timeout - (time.time() - started))
        result = simon_diff.search(
            rounds,
            word_bits=word_bits,
            timeout=remaining,
            workers=workers,
            input_diff=dx,
            input_y=dy,
            output_diff=ox,
            output_y=oy,
            variant=variant,
            min_weight=min_weight,
        )
        if not result.trail:
            break
        trails.append(result)
        min_weight = int(math.floor(result.weight)) + 1
    if not trails:
        return {"ok": False, "message": "enumeration returned no trail", "best": best.as_dict()}
    probs = [2.0 ** (-float(t.weight)) for t in trails]
    log2_hull = math.log2(sum(probs)) if probs else None
    best_log2 = -float(trails[0].weight)
    return {
        "ok": True,
        "cipher": "simon",
        "method": "differential",
        "rounds": rounds,
        "variant": variant or f"SIMON{2 * word_bits}",
        "input_diff": best.input_diff,
        "output_diff": best.output_diff,
        "best_log2": round(best_log2, 6),
        "log2_lower_bound": round(log2_hull, 6) if log2_hull is not None else None,
        "gap_log2": round(log2_hull - best_log2, 6) if log2_hull is not None else None,
        "trail_count": len(trails),
        "active_and": int(sum(t.weight for t in trails)),
        "trails": [
            {
                "weight": round(t.weight, 6),
                "probability_log2": round(-t.weight, 6),
                "active_and": int(t.weight),
                "input_diff": t.input_diff,
                "output_diff": t.output_diff,
            }
            for t in trails
        ],
        "note": "distinct-weight active-AND enumeration; not a complete SIMON hull",
    }
