"""AES active-byte / wide-trail search.

This is deliberately *not* a full differential characteristic model: AES has
an 8-bit S-box, so a DDT-selector model is much larger than the 4-bit SPN
models.  Instead this module searches the standard wide-trail lower bound:

* SubBytes preserves byte activity;
* ShiftRows permutes bytes;
* MixColumns satisfies the branch-number inequality
  ``active_inputs + active_outputs >= 5`` for every non-zero column.

Minimising the number of active S-boxes gives a valid lower bound on the
number of active S-boxes in any differential/linear trail.  It is useful for
round-level planning and for checking the classic AES wide-trail result
(4 rounds => at least 25 active S-boxes), but it is not a probability claim.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ortools.sat.python import cp_model


def _shift_rows_source() -> List[int]:
    # state index = 4*column + row; row r rotates left by r.
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = 4 * ((c + r) % 4) + r
    return out


SRC = _shift_rows_source()


@dataclass
class AesActiveResult:
    rounds: int
    status: str
    active_sboxes: Optional[int]
    input_diff: Optional[str]
    output_diff: Optional[str]
    trail: List[Dict[str, Any]]
    solve_seconds: float
    message: str = ""
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False
    method: str = "differential"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": "aes",
            "method": self.method,
            "kind": "active-sbox" if self.method == "differential" else "active-sbox-linear-bound",
            "rounds": self.rounds,
            "objective": "active",
            "status": self.status,
            "active_sboxes": self.active_sboxes,
            "probability_log2": None,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "solve_seconds": self.solve_seconds,
            "message": self.message,
            "verification": self.verification,
            "verified": self.verified,
        }


def _mask_bytes(value: int) -> List[int]:
    return [(value >> (8 * (15 - i))) & 0xFF for i in range(16)]


def _pack_active(bits: List[int]) -> str:
    out = 0
    for bit in bits:
        out = (out << 1) | (1 if bit else 0)
    return f"{out:032x}"


def search(rounds: int, timeout: float = 60.0, workers: int = 8,
           verbose: int = 0, input_diff: Optional[int] = None,
           output_diff: Optional[int] = None,
           method: str = "differential") -> AesActiveResult:
    t0 = time.time()
    if rounds < 1:
        raise ValueError("rounds must be >= 1")
    if method not in ("differential", "linear"):
        raise ValueError("method must be differential or linear")
    model = cp_model.CpModel()
    x: Dict[tuple, Any] = {}
    for r in range(rounds + 1):
        for i in range(16):
            x[(r, i)] = model.NewBoolVar(f"x_{r}_{i}")
    for r in range(rounds):
        for c in range(4):
            ins = [x[(r, SRC[4 * c + k])] for k in range(4)]
            outs = [x[(r + 1, 4 * c + k)] for k in range(4)]
            any_in = model.NewBoolVar(f"any_{r}_{c}")
            model.AddMaxEquality(any_in, ins)
            model.Add(sum(ins) + sum(outs) >= 5).OnlyEnforceIf(any_in)
            model.Add(sum(outs) == 0).OnlyEnforceIf(any_in.Not())
    if input_diff is not None:
        for i, value in enumerate(_mask_bytes(input_diff)):
            model.Add(x[(0, i)] == (1 if value else 0))
    else:
        model.AddBoolOr([x[(0, i)] for i in range(16)])
    if output_diff is not None:
        for i, value in enumerate(_mask_bytes(output_diff)):
            model.Add(x[(rounds, i)] == (1 if value else 0))
    else:
        model.AddBoolOr([x[(rounds, i)] for i in range(16)])
    model.Minimize(sum(x[(r, i)] for r in range(rounds) for i in range(16)))

    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    if verbose:
        solver.parameters.log_search_progress = True
    code = solver.Solve(model)
    status = solver.StatusName(code).lower()
    elapsed = time.time() - t0
    if code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return AesActiveResult(rounds, status, None, None, None, [], elapsed,
                               "no active-byte pattern found", method=method)
    trail = []
    active = 0
    for r in range(rounds):
        bits = [int(solver.Value(x[(r, i)])) for i in range(16)]
        active += sum(bits)
        per_column = []
        for c in range(4):
            ins = sum(bits[SRC[4 * c + k]] for k in range(4))
            outs = sum(int(solver.Value(x[(r + 1, 4 * c + k)])) for k in range(4))
            per_column.append({"column": c, "active_in": ins, "active_out": outs,
                               "branch_sum": ins + outs})
        trail.append({
            "round": r + 1,
            "active": _pack_active(bits),
            "active_sboxes": sum(bits),
            "columns": per_column,
        })
    in_bits = [int(solver.Value(x[(0, i)])) for i in range(16)]
    out_bits = [int(solver.Value(x[(rounds, i)])) for i in range(16)]
    result = AesActiveResult(
        rounds=rounds,
        status=status,
        active_sboxes=active,
        input_diff=_pack_active(in_bits),
        output_diff=_pack_active(out_bits),
        trail=trail,
        solve_seconds=elapsed,
        method=method,
    )
    verification = verify_trail(result.trail, rounds)
    result.verification = verification
    result.verified = bool(verification.get("ok"))
    return result


def search_linear(rounds: int, timeout: float = 60.0, workers: int = 8,
                  verbose: int = 0, input_mask: Optional[int] = None,
                  output_mask: Optional[int] = None) -> AesActiveResult:
    return search(
        rounds, timeout=timeout, workers=workers, verbose=verbose,
        input_diff=input_mask, output_diff=output_mask, method="linear",
    )


def verify_trail(trail: List[Dict[str, Any]], rounds: Optional[int] = None) -> Dict[str, Any]:
    if not trail:
        return {"ok": False, "message": "empty trail"}
    expected = rounds if rounds is not None else len(trail)
    if len(trail) != expected:
        return {"ok": False, "message": "trail length does not match rounds"}
    total = 0
    for entry in trail:
        raw = int(entry["active"], 16)
        bits = [(raw >> (15 - i)) & 1 for i in range(16)]
        total += sum(bits)
        for column in entry.get("columns") or []:
            ins = int(column["active_in"])
            outs = int(column["active_out"])
            if ins == 0 and outs != 0:
                return {"ok": False, "message": f"round {entry.get('round')}: zero input, non-zero output"}
            if ins and ins + outs < 5:
                return {"ok": False, "message": f"round {entry.get('round')}: branch number violated"}
    return {"ok": True, "active_sboxes": total, "rounds": expected}
