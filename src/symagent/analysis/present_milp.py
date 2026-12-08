"""MILP differential characteristic search for PRESENT.

This is a transition-selector MILP: one binary selector per allowed DDT
transition, plus binary state-mask bits.  It is intentionally independent from
the SAT and CP-SAT models so the three backends can be cross-checked.

The model is a valid MILP encoding.  It does not precompute DDT convex-hull
inequalities; it uses the exact DDT transition list and binary selectors.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional, Tuple

from ortools.linear_solver import pywraplp

from ..ciphers.present import P_TABLE
from .present_diff import SearchResult, allowed_transitions, verify_trail


class PresentMilpModel:
    def __init__(self, rounds: int, objective: str = "weight",
                 input_diff: Optional[int] = None, output_diff: Optional[int] = None,
                 solver_name: str = "SCIP"):
        if rounds < 1:
            raise ValueError("rounds must be >= 1")
        if objective not in ("weight", "active"):
            raise ValueError("objective must be 'weight' or 'active'")
        self.rounds = rounds
        self.objective = objective
        self.input_diff = input_diff
        self.output_diff = output_diff
        self.solver_name = solver_name
        self.solver = pywraplp.Solver.CreateSolver(solver_name)
        if self.solver is None:
            raise RuntimeError(f"OR-Tools MILP solver unavailable: {solver_name}")
        self.x: Dict[Tuple[int, int], Any] = {}
        self.y: Dict[Tuple[int, int], Any] = {}
        self.selectors: Dict[Tuple[int, int, int, int], Any] = {}
        self._build()

    def _x(self, r: int, i: int):
        key = (r, i)
        if key not in self.x:
            self.x[key] = self.solver.BoolVar(f"x_{r}_{i}")
        return self.x[key]

    def _y(self, r: int, i: int):
        key = (r, i)
        if key not in self.y:
            self.y[key] = self.solver.BoolVar(f"y_{r}_{i}")
        return self.y[key]

    def _s(self, r: int, j: int, din: int, dout: int):
        key = (r, j, din, dout)
        if key not in self.selectors:
            self.selectors[key] = self.solver.BoolVar(f"s_{r}_{j}_{din}_{dout}")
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
                for din, dout, logp in allowed_transitions():
                    s = self._s(r, j, din, dout)
                    selectors.append(s)
                    for k in range(4):
                        xi = self._x(r, 4 * j + k)
                        yi = self._y(r, 4 * j + k)
                        if (din >> k) & 1:
                            self.solver.Add(xi >= s)
                        else:
                            self.solver.Add(xi + s <= 1)
                        if (dout >> k) & 1:
                            self.solver.Add(yi >= s)
                        else:
                            self.solver.Add(yi + s <= 1)
                    if din == 0 and dout == 0:
                        weight = 0
                    elif self.objective == "active":
                        weight = 1
                    else:
                        weight = int(round(-logp * 1000))
                    if weight > 0:
                        objective_terms.append(weight * s)
                self.solver.Add(self.solver.Sum(selectors) == 1)

        for r in range(R):
            for i in range(64):
                self.solver.Add(self._x(r + 1, P_TABLE[i]) == self._y(r, i))

        if self.input_diff is not None:
            for i in range(64):
                self.solver.Add(self._x(0, i) == ((self.input_diff >> i) & 1))
        else:
            self.solver.Add(self.solver.Sum([self._x(0, i) for i in range(64)]) >= 1)

        if self.output_diff is not None:
            for i in range(64):
                self.solver.Add(self._x(R, i) == ((self.output_diff >> i) & 1))
        else:
            self.solver.Add(self.solver.Sum([self._x(R, i) for i in range(64)]) >= 1)

        self.solver.Minimize(self.solver.Sum(objective_terms))


def _extract(solver: pywraplp.Solver, model: PresentMilpModel, elapsed: float,
             status: str) -> SearchResult:
    per_round: List[Dict[str, Any]] = []
    active = 0
    logp = 0.0
    in_diff = 0
    out_diff = 0
    from .present_diff import DDT

    for r in range(model.rounds):
        sboxes = []
        state_in = 0
        state_after = 0
        for j in range(16):
            chosen = None
            for (din, dout, _) in allowed_transitions():
                s = model.selectors.get((r, j, din, dout))
                if s is not None and s.solution_value() > 0.5:
                    chosen = (din, dout)
                    break
            if chosen is None:
                raise RuntimeError(f"no selector for round {r} sbox {j}")
            din, dout = chosen
            state_in |= din << (4 * j)
            state_after |= dout << (4 * j)
            if din:
                active += 1
            count = DDT[din][dout]
            if count:
                logp += math.log2(count / 16.0)
            sboxes.append({"index": j, "din": din, "dout": dout})
        from ..ciphers.present import p_layer

        permuted = p_layer(state_after)
        per_round.append(
            {
                "round": r + 1,
                "input_diff": f"{state_in:016x}",
                "after_sbox": f"{state_after:016x}",
                "after_p": f"{permuted:016x}",
                "active_sboxes": sum(1 for s in sboxes if s.get("din")),
                "sboxes": sboxes,
            }
        )
        if r == 0:
            in_diff = state_in
        if r == model.rounds - 1:
            out_diff = permuted
    return SearchResult(
        rounds=model.rounds,
        objective=model.objective,
        status=status,
        active_sboxes=active,
        probability_log2=round(logp, 6),
        input_diff=f"{in_diff:016x}",
        output_diff=f"{out_diff:016x}",
        trail=per_round,
        solve_seconds=elapsed,
    )


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           verbose: int = 0, input_diff: Optional[int] = None,
           output_diff: Optional[int] = None,
           solver_name: str = "SCIP") -> SearchResult:
    t0 = time.time()
    try:
        model = PresentMilpModel(
            rounds=rounds,
            objective=objective,
            input_diff=input_diff,
            output_diff=output_diff,
            solver_name=solver_name,
        )
    except Exception as exc:
        return SearchResult(rounds, objective, "error", None, None, None, None, [], time.time() - t0, str(exc))

    model.solver.SetTimeLimit(int(timeout * 1000))
    if verbose:
        model.solver.EnableOutput()
    status_code = model.solver.Solve()
    elapsed = time.time() - t0

    if status_code == pywraplp.Solver.OPTIMAL:
        status = "optimal"
    elif status_code == pywraplp.Solver.FEASIBLE:
        status = "feasible"
    elif status_code == pywraplp.Solver.INFEASIBLE:
        return SearchResult(rounds, objective, "infeasible", None, None, None, None, [], elapsed,
                            "MILP infeasible")
    else:
        return SearchResult(rounds, objective, "timeout", None, None, None, None, [], elapsed,
                            "MILP time/limit reached")

    try:
        result = _extract(model.solver, model, elapsed, status)
        verification = verify_trail(result.trail)
        result.status = status if verification.get("ok") else "verification_failed"
        result.probability_log2 = verification.get("probability_log2", result.probability_log2)
        result.active_sboxes = verification.get("active_sboxes", result.active_sboxes)
        result.verification = verification
        result.verified = bool(verification.get("ok"))
        return result
    except Exception as exc:
        return SearchResult(rounds, objective, "error", None, None, None, None, [], elapsed, str(exc))
