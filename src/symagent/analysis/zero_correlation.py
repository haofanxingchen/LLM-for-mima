"""Zero-Correlation Linear Cryptanalysis CP-SAT Prover (Bogdanov & Rijmen 2011/2014).

The exact linear dual of ``impossible.py``: fixes a non-zero input linear mask
``alpha`` and output linear mask ``beta`` over ``rounds`` rounds of an SPN
cipher (``LAT + L^T`` via ``SpnLinearCPSATModel``).  If CP-SAT proves
``INFEASIBLE``, every linear trail connecting ``alpha`` to ``beta`` has zero
correlation, formally proving a **zero-correlation linear hull**!

Supports all 14 SPN descriptors in ``ALL_SPN_SPECS``:
PRESENT, GIFT-64, RECTANGLE, SKINNY-64, LED, MIDORI-64, PRINCE,
MANTIS, QARMA-64, CRAFT, NOEKEON, Serpent-S0, GIFTb-128 (GIFT-COFB), PHOTON-144.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from ortools.sat.python import cp_model

from .spn import SpnLinearCPSATModel, SpnSpec, _extract_linear


@dataclass
class ZeroCorrelationResult:
    cipher: str
    rounds: int
    input_mask: str
    output_mask: str
    status: str
    zero_correlation: bool
    solve_seconds: float
    message: str = ""
    witness: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "zero-correlation-linear",
            "rounds": self.rounds,
            "input_mask": self.input_mask,
            "output_mask": self.output_mask,
            "status": self.status,
            "zero_correlation": self.zero_correlation,
            "solve_seconds": self.solve_seconds,
            "message": self.message,
            "witness": self.witness,
            "verified": self.status == "zero_correlation",
        }


def check(spec: SpnSpec, rounds: int, input_mask: int, output_mask: int,
          timeout: float = 30.0, workers: int = 4) -> ZeroCorrelationResult:
    width = (spec.block_bits + 3) // 4
    t0 = time.time()
    try:
        model = SpnLinearCPSATModel(
            spec, rounds, objective="weight",
            input_mask=input_mask, output_mask=output_mask,
        )
    except Exception as exc:
        return ZeroCorrelationResult(
            spec.name, rounds, f"{input_mask:0{width}x}", f"{output_mask:0{width}x}",
            "error", False, round(time.time() - t0, 3), str(exc),
        )
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(0.5, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    code = solver.Solve(model.model)
    elapsed = time.time() - t0
    status = solver.StatusName(code).lower()
    if code == cp_model.INFEASIBLE:
        return ZeroCorrelationResult(
            spec.name, rounds, f"{input_mask:0{width}x}", f"{output_mask:0{width}x}",
            "zero_correlation", True, round(elapsed, 3),
            "CP-SAT INFEASIBLE: no nonzero-LAT linear trail connects the two masks (correlation strictly 0)",
        )
    if code in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        witness = {}
        try:
            trail = _extract_linear(solver, model, status, elapsed)
            witness = trail.as_dict()
        except Exception:
            pass
        return ZeroCorrelationResult(
            spec.name, rounds, f"{input_mask:0{width}x}", f"{output_mask:0{width}x}",
            "nonzero_trail_exists", False, round(elapsed, 3),
            "at least one nonzero linear characteristic connects the two masks",
            witness,
        )
    return ZeroCorrelationResult(
        spec.name, rounds, f"{input_mask:0{width}x}", f"{output_mask:0{width}x}",
        "unknown", False, round(elapsed, 3),
        "solver timed out or returned an unknown status",
    )


def check_for(cipher: str, rounds: int, input_mask: int, output_mask: int,
              timeout: float = 30.0, workers: int = 4) -> ZeroCorrelationResult:
    from .spn_ciphers import ALL_SPN_SPECS

    spec = ALL_SPN_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(f"zero-correlation supports {sorted(ALL_SPN_SPECS)}, not {cipher!r}")
    return check(spec, rounds, input_mask, output_mask, timeout=timeout, workers=workers)


def search_single_bit(cipher: str, rounds: int, max_pairs: int = 64,
                      seed: int = 0, timeout: float = 3.0,
                      workers: int = 4) -> Dict[str, Any]:
    """Randomly sample one-bit input/output masks and return the first formally proved zero-correlation pair."""
    from .spn_ciphers import ALL_SPN_SPECS

    spec = ALL_SPN_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(f"zero-correlation supports {sorted(ALL_SPN_SPECS)}, not {cipher!r}")
    rng = random.Random(seed)
    pairs = [(1 << rng.randrange(spec.block_bits), 1 << rng.randrange(spec.block_bits))
             for _ in range(max(1, int(max_pairs)))]
    checked = 0
    for input_mask, output_mask in pairs:
        result = check(spec, rounds, input_mask, output_mask, timeout=timeout, workers=workers)
        checked += 1
        if result.zero_correlation:
            data = result.as_dict()
            data["checked_pairs"] = checked
            return data
    return {
        "cipher": spec.name,
        "method": "zero-correlation-linear",
        "rounds": rounds,
        "status": "not_found",
        "zero_correlation": False,
        "verified": False,
        "checked_pairs": checked,
        "message": "no zero-correlation one-bit mask pair found in the sample",
    }
