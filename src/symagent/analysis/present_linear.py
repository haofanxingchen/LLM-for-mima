"""CP-SAT linear characteristic search for PRESENT (OR-Tools).

A linear trail is a sequence of masks.  For one S-box layer, ``din`` is the
input mask and ``dout`` is the output mask; the transition weight is
``-log2(|LAT[din][dout]| / 16)``.  The linear layer is the same bit permutation
as in the differential model.

The model is intentionally independent from the differential code path so the
two can be cross-checked and reported separately.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional, Tuple

from ortools.sat.python import cp_model

from ..ciphers.present import P_TABLE, SBOX, p_layer


def _parity(x: int) -> int:
    return bin(x).count("1") & 1


def build_lat() -> List[List[int]]:
    lat = [[0] * 16 for _ in range(16)]
    for a in range(16):
        for b in range(16):
            count = 0
            for x in range(16):
                if _parity(x & a) ^ _parity(SBOX[x] & b) == 0:
                    count += 1
                else:
                    count -= 1
            lat[a][b] = count
    return lat


LAT = build_lat()


def allowed_transitions() -> List[Tuple[int, int, float]]:
    """Return (din, dout, log2_abs_correlation) for non-zero LAT entries."""
    out: List[Tuple[int, int, float]] = []
    for din in range(16):
        for dout in range(16):
            value = abs(LAT[din][dout])
            if value:
                out.append((din, dout, math.log2(value / 16.0)))
    return out


ALLOWED = allowed_transitions()


class PresentLinearCPSATModel:
    def __init__(self, rounds: int, objective: str = "weight",
                 input_mask: Optional[int] = None, output_mask: Optional[int] = None):
        if rounds < 1:
            raise ValueError("rounds must be >= 1")
        if objective not in ("weight", "active"):
            raise ValueError("objective must be 'weight' or 'active'")
        self.rounds = rounds
        self.objective = objective
        self.input_mask = input_mask
        self.output_mask = output_mask
        self.model = cp_model.CpModel()
        self.x: Dict[Tuple[int, int], Any] = {}
        self.y: Dict[Tuple[int, int], Any] = {}
        self.selectors: Dict[Tuple[int, int, int, int], Any] = {}
        self._build()

    def _x(self, r: int, i: int):
        key = (r, i)
        if key not in self.x:
            self.x[key] = self.model.NewBoolVar(f"lx_{r}_{i}")
        return self.x[key]

    def _y(self, r: int, i: int):
        key = (r, i)
        if key not in self.y:
            self.y[key] = self.model.NewBoolVar(f"ly_{r}_{i}")
        return self.y[key]

    def _s(self, r: int, j: int, din: int, dout: int):
        key = (r, j, din, dout)
        if key not in self.selectors:
            self.selectors[key] = self.model.NewBoolVar(f"ls_{r}_{j}_{din}_{dout}")
        return self.selectors[key]

    def _build(self) -> None:
        R = self.rounds
        for r in range(R + 1):
            for i in range(64):
                self._x(r, i)
        for r in range(R):
            for i in range(64):
                self._y(r, i)

        objective_terms = []
        for r in range(R):
            for j in range(16):
                selectors = []
                for din, dout, log2_abs in ALLOWED:
                    s = self._s(r, j, din, dout)
                    selectors.append(s)
                    for k in range(4):
                        self.model.Add(self._x(r, 4 * j + k) == ((din >> k) & 1)).OnlyEnforceIf(s)
                        self.model.Add(self._y(r, 4 * j + k) == ((dout >> k) & 1)).OnlyEnforceIf(s)
                    if din == 0 and dout == 0:
                        weight = 0
                    elif self.objective == "active":
                        weight = 1
                    else:
                        weight = int(round(-log2_abs * 1000))
                    if weight > 0:
                        objective_terms.append(weight * s)
                self.model.AddExactlyOne(selectors)

        for r in range(R):
            for i in range(64):
                self.model.Add(self._x(r + 1, P_TABLE[i]) == self._y(r, i))

        if self.input_mask is not None:
            for i in range(64):
                self.model.Add(self._x(0, i) == ((self.input_mask >> i) & 1))
        else:
            self.model.AddBoolOr([self._x(0, i) for i in range(64)])
        if self.output_mask is not None:
            for i in range(64):
                self.model.Add(self._x(R, i) == ((self.output_mask >> i) & 1))
        else:
            self.model.AddBoolOr([self._x(R, i) for i in range(64)])

        self.objective_expr = sum(objective_terms)
        self.model.Minimize(self.objective_expr)


def _extract(solver: cp_model.CpSolver, model: PresentLinearCPSATModel,
             elapsed: float, status: str) -> Dict[str, Any]:
    per_round: List[Dict[str, Any]] = []
    active = 0
    log2_abs = 0.0
    sign = 1
    in_mask = 0
    out_mask = 0
    for r in range(model.rounds):
        sboxes = []
        state_in = 0
        state_after = 0
        for j in range(16):
            chosen = None
            for (din, dout) in [(a, b) for a, b, _ in ALLOWED]:
                s = model.selectors.get((r, j, din, dout))
                if s is not None and solver.Value(s) == 1:
                    chosen = (din, dout)
                    break
            if chosen is None:
                raise RuntimeError(f"no selector for round {r} sbox {j}")
            din, dout = chosen
            state_in |= din << (4 * j)
            state_after |= dout << (4 * j)
            if din:
                active += 1
            value = LAT[din][dout]
            if value == 0:
                raise RuntimeError(f"zero LAT transition at round {r} sbox {j}")
            log2_abs += math.log2(abs(value) / 16.0)
            if value < 0:
                sign = -sign
            sboxes.append({"index": j, "din": din, "dout": dout, "lat": value})
        permuted = p_layer(state_after)
        per_round.append(
            {
                "round": r + 1,
                "input_mask": f"{state_in:016x}",
                "after_sbox": f"{state_after:016x}",
                "after_p": f"{permuted:016x}",
                "active_sboxes": sum(1 for s in sboxes if s.get("din")),
                "sboxes": sboxes,
            }
        )
        if r == 0:
            in_mask = state_in
        if r == model.rounds - 1:
            out_mask = permuted
    return {
        "cipher": "present",
        "method": "linear",
        "rounds": model.rounds,
        "objective": model.objective,
        "status": status,
        "active_sboxes": active,
        "probability_log2": round(log2_abs, 6),
        "correlation_log2": round(log2_abs, 6),
        "correlation_sign": sign,
        "input_mask": f"{in_mask:016x}",
        "output_mask": f"{out_mask:016x}",
        "input_diff": f"{in_mask:016x}",
        "output_diff": f"{out_mask:016x}",
        "trail": per_round,
        "solve_seconds": round(elapsed, 3),
        "message": "",
    }


def verify_trail(trail: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Independently recompute a linear trail from recorded masks."""
    log2_abs = 0.0
    sign = 1
    active = 0
    prev_after_p: Optional[int] = None
    for entry in trail:
        state_in = int(entry["input_mask"], 16)
        state_after = int(entry["after_sbox"], 16)
        state_p = int(entry["after_p"], 16)
        if prev_after_p is not None and state_in != prev_after_p:
            return {"ok": False, "message": f"round {entry.get('round')}: boundary mismatch"}
        if p_layer(state_after) != state_p:
            return {"ok": False, "message": f"round {entry.get('round')}: pLayer mismatch"}
        for j in range(16):
            din = (state_in >> (4 * j)) & 0xF
            dout = (state_after >> (4 * j)) & 0xF
            if din:
                active += 1
            value = LAT[din][dout]
            if value == 0:
                return {"ok": False, "message": f"round {entry.get('round')} sbox {j}: zero correlation"}
            log2_abs += math.log2(abs(value) / 16.0)
            if value < 0:
                sign = -sign
        prev_after_p = state_p
    return {
        "ok": True,
        "correlation_log2": round(log2_abs, 6),
        "probability_log2": round(log2_abs, 6),
        "correlation_sign": sign,
        "active_sboxes": active,
        "rounds": len(trail),
    }


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           workers: int = 8, verbose: int = 0,
           input_mask: Optional[int] = None,
           output_mask: Optional[int] = None) -> Dict[str, Any]:
    t0 = time.time()
    try:
        model = PresentLinearCPSATModel(
            rounds=rounds,
            objective=objective,
            input_mask=input_mask,
            output_mask=output_mask,
        )
    except Exception as exc:
        return {
            "cipher": "present", "method": "linear", "rounds": rounds,
            "objective": objective, "status": "error", "active_sboxes": None,
            "probability_log2": None, "trail": [], "solve_seconds": round(time.time() - t0, 3),
            "message": str(exc),
        }

    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = timeout
    solver.parameters.num_search_workers = workers
    solver.parameters.log_search_progress = bool(verbose)
    status_code = solver.Solve(model.model)
    elapsed = time.time() - t0
    status_name = solver.StatusName(status_code)
    if status_code == cp_model.OPTIMAL:
        status = "optimal"
    elif status_code == cp_model.FEASIBLE:
        status = "feasible"
    elif status_code in (cp_model.UNKNOWN, cp_model.MODEL_INVALID):
        status = "timeout" if elapsed >= timeout else "error"
    else:
        return {
            "cipher": "present", "method": "linear", "rounds": rounds,
            "objective": objective, "status": "infeasible", "active_sboxes": None,
            "probability_log2": None, "trail": [], "solve_seconds": round(elapsed, 3),
            "message": status_name,
        }
    try:
        result = _extract(solver, model, elapsed, status)
        verification = verify_trail(result["trail"])
        result["verification"] = verification
        result["verified"] = bool(verification.get("ok"))
        if result["verified"]:
            result["probability_log2"] = verification["correlation_log2"]
            result["correlation_log2"] = verification["correlation_log2"]
            result["active_sboxes"] = verification["active_sboxes"]
        return result
    except Exception as exc:
        return {
            "cipher": "present", "method": "linear", "rounds": rounds,
            "objective": objective, "status": "error", "active_sboxes": None,
            "probability_log2": None, "trail": [], "solve_seconds": round(elapsed, 3),
            "message": str(exc),
        }
