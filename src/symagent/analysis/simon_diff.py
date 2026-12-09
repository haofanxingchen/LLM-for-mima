"""SIMON differential characteristic search via OR-Tools CP-SAT.

The model tracks XOR differences bit by bit.  SIMON's round function is

    x' = y ^ ((x <<< 1) & (x <<< 8)) ^ ((x <<< 2) ^ k)

so the only non-linear part is the bitwise AND.  For one AND gate with input
differences (a, b) and output difference g:

* if a = b = 0, then g = 0 and the gate costs 0;
* otherwise g can be 0 or 1 and the gate costs one bit.

This is the standard active-AND characteristic weight.  The model enforces the
exact XOR relation when a gate is inactive and leaves the output bit free when
it is active.  ``verify_trail`` independently re-checks the structural
constraints and active-gate count.

Boundary: this searches differential *characteristics* (a trail of state
differences), not a key-recovery attack and not a full differential hull.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ortools.sat.python import cp_model


def _rol(value: int, n: int, word_bits: int) -> int:
    mask = (1 << word_bits) - 1
    return ((value << n) | (value >> (word_bits - n))) & mask


def _bits(value: int, word_bits: int) -> List[int]:
    return [(value >> i) & 1 for i in range(word_bits)]


def _int(bits: List[int]) -> int:
    return sum(int(b) << i for i, b in enumerate(bits))


def _hex(value: int, word_bits: int) -> str:
    return f"{value:0{(word_bits + 3) // 4}x}"


@dataclass
class SimonTrail:
    variant: str
    word_bits: int
    rounds: int
    trail: List[Dict[str, Any]]
    weight: float
    input_diff: str
    output_diff: str
    seconds: float
    status: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": "simon",
            "variant": self.variant,
            "word_bits": self.word_bits,
            "rounds": self.rounds,
            "status": self.status,
            "objective": "weight",
            "weight": self.weight,
            "probability_log2": -self.weight,
            "active_and": int(self.weight),
            "active_sboxes": int(self.weight),
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.seconds, 3),
            "note": "active-AND characteristic weight; not a key-recovery attack",
        }


def search(rounds: int, word_bits: int = 16, objective: str = "weight",
           timeout: float = 60.0, workers: int = 8,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None,
           input_y: Optional[int] = None,
           output_y: Optional[int] = None,
           variant: Optional[str] = None,
           min_weight: int = 0) -> SimonTrail:
    """Minimize the number of active AND gates for a SIMON characteristic."""
    if word_bits < 8:
        raise ValueError("SIMON word_bits must be at least 8")
    if rounds < 1:
        raise ValueError("rounds must be positive")
    if objective not in ("weight", "active"):
        raise ValueError("SIMON objective must be weight or active")
    variant = variant or f"SIMON{2 * word_bits}"
    start = time.time()
    model = cp_model.CpModel()
    w = word_bits

    dx = [[model.NewBoolVar(f"dx_{r}_{i}") for i in range(w)] for r in range(rounds + 1)]
    dy = [[model.NewBoolVar(f"dy_{r}_{i}") for i in range(w)] for r in range(rounds + 1)]
    active: List[List[Any]] = []

    if input_diff is not None or input_y is not None:
        xv = int(input_diff or 0)
        yv = int(input_y if input_y is not None else 0)
        for i in range(w):
            model.Add(dx[0][i] == ((xv >> i) & 1))
            model.Add(dy[0][i] == ((yv >> i) & 1))
    else:
        model.Add(sum(dx[0]) + sum(dy[0]) >= 1)

    for r in range(rounds):
        gate_row = []
        for i in range(w):
            a = dx[r][(i - 1) % w]      # ROL1
            b = dx[r][(i - 8) % w]      # ROL8
            p = model.NewBoolVar(f"and_active_{r}_{i}")
            model.Add(p >= a)
            model.Add(p >= b)
            model.Add(p <= a + b)
            gate_row.append(p)

            # y' = x, so dy[r+1] is fixed by dx[r].
            model.Add(dy[r + 1][i] == dx[r][i])

            # dx[r+1] = dy[r] ^ g ^ ROL2(dx[r]).
            # g is free exactly when this AND gate is active.
            x2 = dx[r][(i - 2) % w]
            xn = dx[r + 1][i]
            yn = dy[r][i]
            for yy in (0, 1):
                for cc in (0, 1):
                    for nn in (0, 1):
                        if nn == (yy ^ cc):
                            continue
                        # If p=0, this assignment is forbidden.
                        clause = [p]
                        clause.append(yn if yy == 0 else yn.Not())
                        clause.append(x2 if cc == 0 else x2.Not())
                        clause.append(xn if nn == 0 else xn.Not())
                        model.AddBoolOr(clause)
        active.append(gate_row)

    if output_diff is not None or output_y is not None:
        xv = int(output_diff or 0)
        yv = int(output_y if output_y is not None else 0)
        for i in range(w):
            model.Add(dx[rounds][i] == ((xv >> i) & 1))
            model.Add(dy[rounds][i] == ((yv >> i) & 1))
    else:
        model.Add(sum(dx[rounds]) + sum(dy[rounds]) >= 1)

    if min_weight > 0:
        model.Add(sum(p for row in active for p in row) >= int(min_weight))
    model.Minimize(sum(p for row in active for p in row))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = float(timeout)
    solver.parameters.num_search_workers = max(1, int(workers))
    status_code = solver.Solve(model)
    status = {
        cp_model.OPTIMAL: "optimal",
        cp_model.FEASIBLE: "feasible",
        cp_model.INFEASIBLE: "infeasible",
        cp_model.MODEL_INVALID: "invalid",
        cp_model.UNKNOWN: "timeout",
    }.get(status_code, "unknown")
    if status not in ("optimal", "feasible"):
        return SimonTrail(variant, w, rounds, [], math.inf, "", "", time.time() - start, status)

    trail: List[Dict[str, Any]] = []
    total = 0
    for r in range(rounds):
        xv = _int([solver.Value(b) for b in dx[r]])
        yv = _int([solver.Value(b) for b in dy[r]])
        xo = _int([solver.Value(b) for b in dx[r + 1]])
        yo = _int([solver.Value(b) for b in dy[r + 1]])
        row = active[r]
        weight = sum(int(solver.Value(p)) for p in row)
        total += weight
        trail.append({
            "round": r + 1,
            "dx_in": _hex(xv, w),
            "dy_in": _hex(yv, w),
            "dx_out": _hex(xo, w),
            "dy_out": _hex(yo, w),
            "weight": weight,
            "active_and": weight,
            "probability_log2": -float(weight),
        })
    first = trail[0]
    last = trail[-1]
    return SimonTrail(
        variant=variant,
        word_bits=w,
        rounds=rounds,
        trail=trail,
        weight=float(total),
        input_diff=f"{first['dx_in']}{first['dy_in']}",
        output_diff=f"{last['dx_out']}{last['dy_out']}",
        seconds=time.time() - start,
        status=status,
    )


def verify_trail(trail: List[Dict[str, Any]], word_bits: int) -> Dict[str, Any]:
    """Recompute active gates and structural XOR relations for a trail."""
    w = word_bits
    mask = (1 << w) - 1
    total = 0
    if not trail:
        return {"ok": False, "message": "empty trail"}
    for entry in trail:
        try:
            dx = int(entry["dx_in"], 16)
            dy = int(entry["dy_in"], 16)
            dx_out = int(entry["dx_out"], 16)
            dy_out = int(entry["dy_out"], 16)
        except (KeyError, TypeError, ValueError) as exc:
            return {"ok": False, "message": f"round {entry.get('round')}: bad fields: {exc}"}
        if dy_out != dx:
            return {"ok": False, "message": f"round {entry.get('round')}: y' != x"}
        active_mask = (_rol(dx, 1, w) | _rol(dx, 8, w)) & mask
        weight = active_mask.bit_count()
        expected = (dy ^ _rol(dx, 2, w))
        for i in range(w):
            if ((active_mask >> i) & 1) == 0:
                if ((dx_out ^ expected) >> i) & 1:
                    return {"ok": False, "message": f"round {entry.get('round')}: inactive gate bit {i} violates XOR"}
        total += weight
        if int(entry.get("weight", weight)) != weight:
            return {"ok": False, "message": f"round {entry.get('round')}: weight mismatch"}
    return {
        "ok": True,
        "weight": total,
        "active_and": total,
        "active_sboxes": total,
        "probability_log2": -float(total),
        "rounds": len(trail),
    }
