"""Impossible-differential proof via the SPN DDT/CP-SAT model.

The model is exact for a fixed pair of input/output differences: if the
constraints are unsatisfiable, no differential characteristic can connect the
two endpoints.  This is a verifier/prover for candidate impossible
differentials, not a complete search over all truncated patterns.

``search_single_bit`` is a small heuristic search over one-bit input/output
differences.  It is useful for finding reproducible teaching examples, but
does not replace a dedicated impossible-differential search.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from ortools.sat.python import cp_model

from .spn import SpnCPSATModel, SpnSpec, _extract


@dataclass
class ImpossibleResult:
    cipher: str
    rounds: int
    input_diff: str
    output_diff: str
    status: str
    impossible: bool
    solve_seconds: float
    message: str = ""
    witness: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "impossible-differential",
            "rounds": self.rounds,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "status": self.status,
            "impossible": self.impossible,
            "solve_seconds": self.solve_seconds,
            "message": self.message,
            "witness": self.witness,
            "verified": self.status == "impossible",
        }


def check(spec: SpnSpec, rounds: int, input_diff: int, output_diff: int,
          timeout: float = 30.0, workers: int = 4) -> ImpossibleResult:
    width = (spec.block_bits + 3) // 4
    t0 = time.time()
    try:
        model = SpnCPSATModel(
            spec, rounds, objective="weight",
            input_diff=input_diff, output_diff=output_diff,
        )
    except Exception as exc:
        return ImpossibleResult(
            spec.name, rounds, f"{input_diff:0{width}x}", f"{output_diff:0{width}x}",
            "error", False, time.time() - t0, str(exc),
        )
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(0.5, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    code = solver.Solve(model.model)
    elapsed = time.time() - t0
    status = solver.StatusName(code).lower()
    if code == cp_model.INFEASIBLE:
        return ImpossibleResult(
            spec.name, rounds, f"{input_diff:0{width}x}", f"{output_diff:0{width}x}",
            "impossible", True, round(elapsed, 3),
            "no DDT/linear-layer assignment connects the two endpoints",
        )
    if code in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        witness = {}
        try:
            trail = _extract(solver, model, status, elapsed)
            witness = trail.as_dict()
        except Exception:
            pass
        return ImpossibleResult(
            spec.name, rounds, f"{input_diff:0{width}x}", f"{output_diff:0{width}x}",
            "possible", False, round(elapsed, 3),
            "a differential characteristic exists (not necessarily high probability)",
            witness,
        )
    return ImpossibleResult(
        spec.name, rounds, f"{input_diff:0{width}x}", f"{output_diff:0{width}x}",
        "unknown", False, round(elapsed, 3),
        "solver timed out or returned an unknown status",
    )


def check_for(cipher: str, rounds: int, input_diff: int, output_diff: int,
              timeout: float = 30.0, workers: int = 4) -> ImpossibleResult:
    from .spn_ciphers import DIVISION_SPECS

    spec = DIVISION_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(f"impossible-differential supports {sorted(DIVISION_SPECS)}, not {cipher!r}")
    return check(spec, rounds, input_diff, output_diff, timeout=timeout, workers=workers)


def search_single_bit(cipher: str, rounds: int, max_pairs: int = 64,
                      seed: int = 0, timeout: float = 3.0,
                      workers: int = 4) -> Dict[str, Any]:
    """Randomly sample one-bit input/output differences and return the first proof."""
    from .spn_ciphers import DIVISION_SPECS

    spec = DIVISION_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(f"impossible-differential supports {sorted(DIVISION_SPECS)}, not {cipher!r}")
    rng = random.Random(seed)
    pairs = [(1 << rng.randrange(spec.block_bits), 1 << rng.randrange(spec.block_bits))
             for _ in range(max(1, int(max_pairs)))]
    checked = 0
    for input_diff, output_diff in pairs:
        result = check(spec, rounds, input_diff, output_diff, timeout=timeout, workers=workers)
        checked += 1
        if result.impossible:
            data = result.as_dict()
            data["checked_pairs"] = checked
            return data
    return {
        "cipher": spec.name,
        "method": "impossible-differential",
        "rounds": rounds,
        "status": "not_found",
        "impossible": False,
        "checked_pairs": checked,
        "message": "no impossible one-bit pair found in the sample",
    }
