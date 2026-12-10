"""SMT differential characteristic search for PRESENT using Z3.

This is a third backend over the same PRESENT DDT/pLayer model as the SAT and
CP-SAT engines.  It uses Z3's Boolean selectors plus an Optimize objective, so
it is an SMT formulation rather than a re-implementation of the SAT solver.
The independent verifier in :mod:`present_diff` is still applied to every
returned trail.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional, Tuple

try:
    from z3 import Bool, If, Implies, Optimize, Or, PbEq, Sum, sat, unknown
except ImportError as exc:  # pragma: no cover - handled by the caller
    raise ImportError("z3-solver is required for the PRESENT SMT backend") from exc

from ..ciphers.present import P_TABLE, p_layer
from .present_diff import DDT, ALLOWED, SearchResult, verify_trail


class PresentSMTModel:
    def __init__(self, rounds: int, objective: str = "weight",
                 input_diff: Optional[int] = None, output_diff: Optional[int] = None):
        if rounds < 1:
            raise ValueError("rounds must be >= 1")
        if objective not in ("weight", "active"):
            raise ValueError("objective must be 'weight' or 'active'")
        self.rounds = rounds
        self.objective = objective
        self.input_diff = input_diff
        self.output_diff = output_diff
        self.optimizer = Optimize()
        self.x: Dict[Tuple[int, int], Any] = {}
        self.y: Dict[Tuple[int, int], Any] = {}
        self.selectors: Dict[Tuple[int, int, int, int], Any] = {}
        self._build()

    def _x(self, r: int, i: int):
        key = (r, i)
        if key not in self.x:
            self.x[key] = Bool(f"x_{r}_{i}")
        return self.x[key]

    def _y(self, r: int, i: int):
        key = (r, i)
        if key not in self.y:
            self.y[key] = Bool(f"y_{r}_{i}")
        return self.y[key]

    def _s(self, r: int, j: int, din: int, dout: int):
        key = (r, j, din, dout)
        if key not in self.selectors:
            self.selectors[key] = Bool(f"s_{r}_{j}_{din}_{dout}")
        return self.selectors[key]

    def _build(self) -> None:
        R = self.rounds
        objective_terms = []
        for r in range(R):
            for j in range(16):
                selectors = []
                for din, dout, logp in ALLOWED:
                    s = self._s(r, j, din, dout)
                    selectors.append(s)
                    for k in range(4):
                        self.optimizer.add(
                            Implies(s, self._x(r, 4 * j + k) == bool((din >> k) & 1))
                        )
                        self.optimizer.add(
                            Implies(s, self._y(r, 4 * j + k) == bool((dout >> k) & 1))
                        )
                    if din == 0 and dout == 0:
                        weight = 0
                    elif self.objective == "active":
                        weight = 1
                    else:
                        weight = int(round(-logp * 1000))
                    if weight > 0:
                        objective_terms.append(If(s, weight, 0))
                self.optimizer.add(PbEq([(s, 1) for s in selectors], 1))

        for r in range(R):
            for i in range(64):
                self.optimizer.add(self._x(r + 1, P_TABLE[i]) == self._y(r, i))

        if self.input_diff is not None:
            for i in range(64):
                self.optimizer.add(self._x(0, i) == bool((self.input_diff >> i) & 1))
        else:
            self.optimizer.add(Or([self._x(0, i) for i in range(64)]))
        if self.output_diff is not None:
            for i in range(64):
                self.optimizer.add(self._x(R, i) == bool((self.output_diff >> i) & 1))
        else:
            self.optimizer.add(Or([self._x(R, i) for i in range(64)]))

        self.optimizer.minimize(Sum(objective_terms))


def _is_true(model: Any, expr: Any) -> bool:
    return bool(model.eval(expr, model_completion=True))


def _extract(model: Any, smt: PresentSMTModel, elapsed: float, status: str) -> SearchResult:
    per_round: List[Dict[str, Any]] = []
    active = 0
    logp = 0.0
    in_diff = 0
    out_diff = 0
    for r in range(smt.rounds):
        sboxes = []
        state_in = 0
        state_after = 0
        for j in range(16):
            chosen = None
            for din, dout, _ in ALLOWED:
                selector = smt.selectors.get((r, j, din, dout))
                if selector is not None and _is_true(model, selector):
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
        if r == smt.rounds - 1:
            out_diff = permuted
    return SearchResult(
        rounds=smt.rounds,
        objective=smt.objective,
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
           output_diff: Optional[int] = None) -> SearchResult:
    """Search one PRESENT differential characteristic with Z3."""
    t0 = time.time()
    try:
        smt = PresentSMTModel(
            rounds=rounds,
            objective=objective,
            input_diff=input_diff,
            output_diff=output_diff,
        )
        smt.optimizer.set("timeout", max(1, int(timeout * 1000)))
        if verbose:
            smt.optimizer.set("verbose", 1)
    except Exception as exc:
        return SearchResult(rounds, objective, "error", None, None, None, None, [], time.time() - t0, str(exc))

    try:
        result = smt.optimizer.check()
    except Exception as exc:
        return SearchResult(rounds, objective, "error", None, None, None, None, [],
                            time.time() - t0, str(exc))
    elapsed = time.time() - t0
    if result == sat:
        model = smt.optimizer.model()
        try:
            trail = _extract(model, smt, elapsed, "optimal" if objective == "weight" else "feasible")
            verification = verify_trail(trail.trail)
            trail.status = trail.status if verification.get("ok") else "verification_failed"
            trail.probability_log2 = verification.get("probability_log2", trail.probability_log2)
            trail.active_sboxes = verification.get("active_sboxes", trail.active_sboxes)
            trail.verification = verification
            trail.verified = bool(verification.get("ok"))
            return trail
        except Exception as exc:
            return SearchResult(rounds, objective, "error", None, None, None, None, [], elapsed, str(exc))
    if result == unknown:
        reason = smt.optimizer.reason_unknown()
        status = "timeout" if "timeout" in reason.lower() or elapsed >= timeout else "unknown"
        return SearchResult(rounds, objective, status, None, None, None, None, [], elapsed, reason)
    return SearchResult(rounds, objective, "infeasible", None, None, None, None, [], elapsed,
                        "SMT model is unsatisfiable")
