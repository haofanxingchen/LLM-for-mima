"""PRINCE differential search: forward rounds and the full 12-round sequence.

The full PRINCE core is

    5 x (S -> M),  S -> M' -> S^-1,  5 x (M^-1 -> S^-1)

Keys and round constants cancel in XOR differences.  The model is a layered
CP-SAT model: S/S^-1 layers use the exact DDT, M/M'/M^-1 layers use GF(2) XOR
rows.  ``mode="forward"`` keeps the earlier 1-5 forward S/M model;
``mode="full"`` models the complete core.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ortools.sat.python import cp_model

from ..ciphers.prince import SBOX, _m_inv_layer, _m_layer, _m_prime

BITS = 64
MASK = (1 << BITS) - 1


def _ddt(sbox: Sequence[int]) -> List[List[int]]:
    n = len(sbox)
    ddt = [[0] * n for _ in range(n)]
    for din in range(n):
        for x in range(n):
            ddt[din][sbox[x] ^ sbox[x ^ din]] += 1
    return ddt


def _inverse_sbox(sbox: Sequence[int]) -> List[int]:
    out = [0] * len(sbox)
    for i, value in enumerate(sbox):
        out[value] = i
    return out


def _rows(fn) -> Tuple[int, ...]:
    rows = []
    for j in range(BITS):
        mask = 0
        for i in range(BITS):
            if (fn(1 << i) >> j) & 1:
                mask |= 1 << i
        rows.append(mask)
    return tuple(rows)


SBOX_INV = _inverse_sbox(SBOX)
DDT_S = _ddt(SBOX)
DDT_SINV = _ddt(SBOX_INV)
ROWS_M = _rows(_m_layer)
ROWS_M_INV = _rows(_m_inv_layer)
ROWS_MPRIME = _rows(_m_prime)
GROUPS = tuple(tuple(range(4 * j, 4 * j + 4)) for j in range(16))


def _s_layer(name: str, ddt: List[List[int]]) -> Dict[str, Any]:
    return {"kind": "s", "name": name, "ddt": ddt}


def _l_layer(name: str, rows: Tuple[int, ...]) -> Dict[str, Any]:
    return {"kind": "l", "name": name, "rows": rows}


def forward_layers(rounds: int) -> List[Dict[str, Any]]:
    if rounds < 1 or rounds > 5:
        raise ValueError("forward PRINCE model supports 1..5 rounds")
    layers = []
    for _ in range(rounds):
        layers.append(_s_layer("S", DDT_S))
        layers.append(_l_layer("M", ROWS_M))
    return layers


def full_layers() -> List[Dict[str, Any]]:
    layers: List[Dict[str, Any]] = []
    for _ in range(5):
        layers.append(_s_layer("S", DDT_S))
        layers.append(_l_layer("M", ROWS_M))
    layers.append(_s_layer("S", DDT_S))
    layers.append(_l_layer("M'", ROWS_MPRIME))
    layers.append(_s_layer("S^-1", DDT_SINV))
    for _ in range(5):
        layers.append(_l_layer("M^-1", ROWS_M_INV))
        layers.append(_s_layer("S^-1", DDT_SINV))
    return layers


@dataclass
class PrinceResult:
    mode: str
    rounds: int
    status: str
    probability_log2: Optional[float]
    active_sboxes: int
    input_diff: Optional[str]
    output_diff: Optional[str]
    trail: List[Dict[str, Any]]
    solve_seconds: float
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False
    message: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": "prince",
            "method": "differential",
            "mode": self.mode,
            "rounds": self.rounds,
            "status": self.status,
            "probability_log2": self.probability_log2,
            "active_sboxes": self.active_sboxes,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "solve_seconds": self.solve_seconds,
            "verification": self.verification,
            "verified": self.verified,
            "message": self.message,
            "model_boundary": (
                "forward S/M rounds only; middle/inverse not modeled"
                if self.mode == "forward" else "full PRINCE core sequence"
            ),
        }


class LayeredModel:
    def __init__(self, layers: Sequence[Dict[str, Any]], objective: str,
                 input_diff: Optional[int], output_diff: Optional[int]):
        if objective not in ("weight", "active"):
            raise ValueError("objective must be weight or active")
        self.layers = list(layers)
        self.objective = objective
        self.model = cp_model.CpModel()
        self.x: Dict[Tuple[int, int], Any] = {}
        self.selectors: Dict[Tuple[int, int, int, int], Any] = {}
        for boundary in range(len(self.layers) + 1):
            for bit in range(BITS):
                self.x[(boundary, bit)] = self.model.NewBoolVar(f"x_{boundary}_{bit}")
        self._build(input_diff, output_diff)

    def _build(self, input_diff: Optional[int], output_diff: Optional[int]) -> None:
        objective_terms = []
        for index, layer in enumerate(self.layers):
            if layer["kind"] == "s":
                ddt = layer["ddt"]
                for group_index, group in enumerate(GROUPS):
                    selectors = []
                    for din in range(16):
                        for dout in range(16):
                            count = ddt[din][dout]
                            if not count:
                                continue
                            s = self.model.NewBoolVar(f"s_{index}_{group_index}_{din}_{dout}")
                            self.selectors[(index, group_index, din, dout)] = s
                            selectors.append(s)
                            for k, bit in enumerate(group):
                                self.model.Add(self.x[(index, bit)] == ((din >> k) & 1)).OnlyEnforceIf(s)
                                self.model.Add(self.x[(index + 1, bit)] == ((dout >> k) & 1)).OnlyEnforceIf(s)
                            if din == 0 and dout == 0:
                                weight = 0
                            elif self.objective == "active":
                                weight = 1
                            else:
                                weight = int(round(-math.log2(count / 16.0) * 1000))
                            if weight > 0:
                                objective_terms.append(weight * s)
                    self.model.AddExactlyOne(selectors)
            else:
                rows = layer["rows"]
                for out_bit, mask in enumerate(rows):
                    variables = [self.x[(index, i)] for i in range(BITS) if (mask >> i) & 1]
                    out = self.x[(index + 1, out_bit)]
                    if not variables:
                        self.model.Add(out == 0)
                    elif len(variables) == 1:
                        self.model.Add(out == variables[0])
                    else:
                        self.model.AddBoolXOr(variables + [out.Not()])
        if input_diff is not None:
            for bit in range(BITS):
                self.model.Add(self.x[(0, bit)] == ((input_diff >> bit) & 1))
        else:
            self.model.AddBoolOr([self.x[(0, bit)] for bit in range(BITS)])
        last = len(self.layers)
        if output_diff is not None:
            for bit in range(BITS):
                self.model.Add(self.x[(last, bit)] == ((output_diff >> bit) & 1))
        else:
            self.model.AddBoolOr([self.x[(last, bit)] for bit in range(BITS)])
        self.model.Minimize(sum(objective_terms))


def _extract(solver: cp_model.CpSolver, model: LayeredModel, mode: str,
             rounds: int, status: str, elapsed: float) -> PrinceResult:
    trail: List[Dict[str, Any]] = []
    active = 0
    logp = 0.0
    for index, layer in enumerate(model.layers):
        state_in = 0
        state_out = 0
        for bit in range(BITS):
            if solver.Value(model.x[(index, bit)]):
                state_in |= 1 << bit
            if solver.Value(model.x[(index + 1, bit)]):
                state_out |= 1 << bit
        entry: Dict[str, Any] = {
            "layer": index + 1,
            "kind": layer["kind"],
            "name": layer["name"],
            "input_diff": f"{state_in:016x}",
            "output_diff": f"{state_out:016x}",
        }
        if layer["kind"] == "s":
            sboxes = []
            for group_index, _ in enumerate(GROUPS):
                chosen = None
                for din in range(16):
                    for dout in range(16):
                        s = model.selectors.get((index, group_index, din, dout))
                        if s is not None and solver.Value(s) == 1:
                            chosen = (din, dout)
                            break
                    if chosen:
                        break
                if chosen is None:
                    raise RuntimeError(f"no selector at layer {index} group {group_index}")
                din, dout = chosen
                count = layer["ddt"][din][dout]
                if count == 0:
                    raise RuntimeError("invalid DDT transition")
                if din:
                    active += 1
                logp += math.log2(count / 16.0)
                sboxes.append({"index": group_index, "din": din, "dout": dout})
            entry["sboxes"] = sboxes
        trail.append(entry)
    input_diff = int(trail[0]["input_diff"], 16)
    output_diff = int(trail[-1]["output_diff"], 16)
    result = PrinceResult(
        mode=mode,
        rounds=rounds,
        status=status,
        probability_log2=round(logp, 6),
        active_sboxes=active,
        input_diff=f"{input_diff:016x}",
        output_diff=f"{output_diff:016x}",
        trail=trail,
        solve_seconds=elapsed,
    )
    result.verification = verify_trail(trail, model.layers)
    result.verified = bool(result.verification.get("ok"))
    return result


def search(rounds: int = 1, mode: str = "forward", objective: str = "weight",
           timeout: float = 60.0, workers: int = 8, verbose: int = 0,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None) -> PrinceResult:
    if mode == "auto":
        mode = "full" if rounds == 12 else "forward"
    if mode == "forward":
        layers = forward_layers(rounds)
    elif mode == "full":
        if rounds not in (12, 0):
            raise ValueError("full PRINCE mode uses rounds=12")
        rounds = 12
        layers = full_layers()
    else:
        raise ValueError("mode must be forward, full or auto")
    t0 = time.time()
    try:
        model = LayeredModel(layers, objective, input_diff, output_diff)
    except Exception as exc:
        return PrinceResult(mode, rounds, "error", None, 0, None, None, [], 0.0,
                            message=str(exc))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    if verbose:
        solver.parameters.log_search_progress = True
    code = solver.Solve(model.model)
    status = solver.StatusName(code).lower()
    elapsed = time.time() - t0
    if code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return PrinceResult(mode, rounds, status, None, 0, None, None, [], elapsed,
                            message="no trail found")
    return _extract(solver, model, mode, rounds, status, elapsed)


def verify_trail(trail: List[Dict[str, Any]], layers: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    if len(trail) != len(layers):
        return {"ok": False, "message": "trail length does not match layers"}
    prev = None
    total = 0.0
    active = 0
    for entry, layer in zip(trail, layers):
        if prev is not None and int(entry["input_diff"], 16) != prev:
            return {"ok": False, "message": f"layer {entry['layer']}: boundary mismatch"}
        if layer["kind"] == "s":
            for item in entry.get("sboxes") or []:
                din = int(item["din"])
                dout = int(item["dout"])
                count = layer["ddt"][din][dout]
                if count == 0:
                    return {"ok": False, "message": f"layer {entry['layer']}: invalid DDT"}
                if din:
                    active += 1
                total += math.log2(count / 16.0)
        else:
            rows = layer["rows"]
            expected = 0
            value = int(entry["input_diff"], 16)
            for out_bit, mask in enumerate(rows):
                if (mask & value).bit_count() & 1:
                    expected |= 1 << out_bit
            if expected != int(entry["output_diff"], 16):
                return {"ok": False, "message": f"layer {entry['layer']}: linear mismatch"}
        prev = int(entry["output_diff"], 16)
    return {
        "ok": True,
        "probability_log2": round(total, 6),
        "active_sboxes": active,
        "layers": len(trail),
    }
