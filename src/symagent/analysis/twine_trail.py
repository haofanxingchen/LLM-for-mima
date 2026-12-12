"""TWINE differential/linear characteristic search.

TWINE's round is a nibble-oriented generalized Feistel function:

    for j in 0..7:
        x[2j+1] ^= S(x[2j] ^ rk[j])
    x = permute(x)

Key addition and round constants vanish in XOR differences and linear masks,
so the model only needs the S-box DDT/LAT, the XOR into odd nibbles, and the
nibble permutation.  The model is intentionally a characteristic search, not a
key-recovery attack.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ortools.sat.python import cp_model

from ..ciphers.twine import SBOX, SHUF, SHUF_INV
from .spn import build_ddt, build_lat


def _hex_width(bits: int) -> int:
    return (bits + 3) // 4


def _nibbles(value: int) -> List[int]:
    return [(value >> (4 * (15 - i))) & 0xF for i in range(16)]


def _pack(cells: List[int]) -> int:
    out = 0
    for cell in cells:
        out = (out << 4) | (cell & 0xF)
    return out


DDT = build_ddt(SBOX)
LAT = build_lat(SBOX)


@dataclass
class TwineResult:
    cipher: str
    method: str
    rounds: int
    objective: str
    status: str
    active_sboxes: Optional[int]
    probability_log2: Optional[float]
    correlation_sign: Optional[int]
    input_diff: Optional[str]
    output_diff: Optional[str]
    trail: List[Dict[str, Any]]
    solve_seconds: float
    message: str = ""
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False

    def as_dict(self) -> Dict[str, Any]:
        data = {
            "cipher": self.cipher,
            "method": self.method,
            "rounds": self.rounds,
            "objective": self.objective,
            "status": self.status,
            "active_sboxes": self.active_sboxes,
            "probability_log2": self.probability_log2,
            "correlation_sign": self.correlation_sign,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "solve_seconds": self.solve_seconds,
            "message": self.message,
            "verification": self.verification,
            "verified": self.verified,
        }
        if self.method == "linear":
            data["correlation_log2"] = self.probability_log2
            data["input_mask"] = self.input_diff
            data["output_mask"] = self.output_diff
        return data


def _differential_table(objective: str) -> List[Tuple[int, int, int]]:
    out = []
    for din in range(16):
        for dout in range(16):
            count = DDT[din][dout]
            if not count:
                continue
            if din == 0 and dout == 0:
                cost = 0
            elif objective == "active":
                cost = 1
            else:
                cost = int(round(-math.log2(count / 16.0) * 1000))
            out.append((din, dout, cost))
    return out


def _linear_table(objective: str) -> List[Tuple[int, int, int]]:
    out = []
    for u in range(16):
        for v in range(16):
            value = LAT[u][v]
            if not value:
                continue
            if u == 0 and v == 0:
                cost = 0
            elif objective == "active":
                cost = 1
            else:
                cost = int(round(-math.log2(abs(value) / 16.0) * 1000))
            out.append((u, v, cost))
    return out


def _build_model(rounds: int, method: str, objective: str,
                 input_value: Optional[int], output_value: Optional[int]):
    if rounds < 1:
        raise ValueError("rounds must be >= 1")
    if objective not in ("weight", "active"):
        raise ValueError("objective must be 'weight' or 'active'")
    model = cp_model.CpModel()
    x: Dict[Tuple[int, int], Any] = {}
    for r in range(rounds + 1):
        for i in range(16):
            x[(r, i)] = model.NewIntVar(0, 15, f"x_{r}_{i}")
    costs = []
    table = _differential_table(objective) if method == "differential" else _linear_table(objective)
    for r in range(rounds):
        temp = [None] * 16
        for j in range(8):
            a = x[(r, 2 * j)]
            b = x[(r, 2 * j + 1)]
            s = model.NewIntVar(0, 15, f"s_{r}_{j}")
            cost = model.NewIntVar(0, 4000, f"c_{r}_{j}")
            model.AddAllowedAssignments([a, s, cost], table)
            out = model.NewIntVar(0, 15, f"o_{r}_{j}")
            model.AddAllowedAssignments(
                [b, s, out],
                [(u, v, u ^ v) for u in range(16) for v in range(16)],
            )
            temp[2 * j] = a
            temp[2 * j + 1] = out
            costs.append(cost)
        for h in range(16):
            model.Add(x[(r + 1, h)] == temp[SHUF_INV[h]])

    if input_value is not None:
        for i, value in enumerate(_nibbles(input_value)):
            model.Add(x[(0, i)] == value)
    else:
        model.Add(sum(x[(0, i)] for i in range(16)) >= 1)
    if output_value is not None:
        for i, value in enumerate(_nibbles(output_value)):
            model.Add(x[(rounds, i)] == value)
    else:
        model.Add(sum(x[(rounds, i)] for i in range(16)) >= 1)
    # Exclude the trivial odd-nibble-only trail that never enters the S-box.
    model.Add(sum(costs) >= 1)
    model.Minimize(sum(costs))
    return model, x


def _extract(solver: cp_model.CpSolver, model, x, rounds: int, method: str,
             objective: str, status: str, elapsed: float) -> TwineResult:
    width = _hex_width(64)
    trail: List[Dict[str, Any]] = []
    active = 0
    log2_abs = 0.0
    sign = 1
    in_value = 0
    out_value = 0
    for r in range(rounds):
        cells = [solver.Value(x[(r, i)]) for i in range(16)]
        nxt = [solver.Value(x[(r + 1, i)]) for i in range(16)]
        # Invert the nibble permutation: after = nxt[SHUF[h]].
        temp = [nxt[SHUF[h]] for h in range(16)]
        sboxes = []
        for j in range(8):
            din = cells[2 * j]
            dout = temp[2 * j + 1] ^ cells[2 * j + 1]
            table = DDT if method == "differential" else LAT
            value = table[din][dout]
            if value == 0:
                raise RuntimeError(f"invalid {method} transition at round {r} sbox {j}")
            if din:
                active += 1
            if method == "differential":
                log2_abs += math.log2(value / 16.0)
            else:
                log2_abs += math.log2(abs(value) / 16.0)
                if value < 0:
                    sign = -sign
            sboxes.append({"index": j, "din": din, "dout": dout, "value": value})
        if r == 0:
            in_value = _pack(cells)
        if r == rounds - 1:
            out_value = _pack(nxt)
        trail.append({
            "round": r + 1,
            "input_diff" if method == "differential" else "input_mask": f"{_pack(cells):0{width}x}",
            "after_sbox": f"{_pack(temp):0{width}x}",
            "after_perm": f"{_pack(nxt):0{width}x}",
            "active_sboxes": sum(1 for item in sboxes if item["din"]),
            "sboxes": sboxes,
        })
    return TwineResult(
        cipher="twine",
        method=method,
        rounds=rounds,
        objective=objective,
        status=status,
        active_sboxes=active,
        probability_log2=round(log2_abs, 6),
        correlation_sign=sign if method == "linear" else None,
        input_diff=f"{in_value:0{width}x}",
        output_diff=f"{out_value:0{width}x}",
        trail=trail,
        solve_seconds=elapsed,
    )


def _search(rounds: int, method: str, objective: str, timeout: float,
            workers: int, verbose: int, input_value: Optional[int],
            output_value: Optional[int]) -> TwineResult:
    t0 = time.time()
    try:
        model, x = _build_model(rounds, method, objective, input_value, output_value)
    except Exception as exc:
        return TwineResult("twine", method, rounds, objective, "error", None, None, None,
                           None, None, [], time.time() - t0, str(exc))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    if verbose:
        solver.parameters.log_search_progress = True
    code = solver.Solve(model)
    status = solver.StatusName(code).lower()
    elapsed = time.time() - t0
    if code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return TwineResult("twine", method, rounds, objective, status, None, None, None,
                           None, None, [], elapsed, "no trail found")
    result = _extract(solver, model, x, rounds, method, objective, status, elapsed)
    verification = verify_trail(method, result.trail, rounds)
    result.verification = verification
    result.verified = bool(verification.get("ok"))
    return result


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           workers: int = 8, verbose: int = 0,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None) -> TwineResult:
    return _search(rounds, "differential", objective, timeout, workers, verbose,
                   input_diff, output_diff)


def search_linear(rounds: int, objective: str = "weight", timeout: float = 60.0,
                  workers: int = 8, verbose: int = 0,
                  input_mask: Optional[int] = None,
                  output_mask: Optional[int] = None) -> TwineResult:
    return _search(rounds, "linear", objective, timeout, workers, verbose,
                   input_mask, output_mask)


def verify_trail(method: str, trail: List[Dict[str, Any]],
                 rounds: Optional[int] = None) -> Dict[str, Any]:
    if not trail:
        return {"ok": False, "message": "empty trail"}
    expected = rounds if rounds is not None else len(trail)
    if len(trail) != expected:
        return {"ok": False, "message": "trail length does not match rounds"}
    table = DDT if method == "differential" else LAT
    log2_abs = 0.0
    sign = 1
    active = 0
    prev = None
    for entry in trail:
        key = "input_diff" if method == "differential" else "input_mask"
        state = _nibbles(int(entry[key], 16))
        if prev is not None and state != prev:
            return {"ok": False, "message": f"round {entry.get('round')}: boundary mismatch"}
        after = state[:]
        for item in entry.get("sboxes") or []:
            din = int(item["din"])
            dout = int(item["dout"])
            j = int(item["index"])
            if din != state[2 * j]:
                return {"ok": False, "message": f"round {entry.get('round')}: S-box input mismatch"}
            value = table[din][dout]
            if value == 0:
                return {"ok": False, "message": f"round {entry.get('round')}: invalid transition"}
            if din:
                active += 1
            if method == "differential":
                log2_abs += math.log2(value / 16.0)
            else:
                log2_abs += math.log2(abs(value) / 16.0)
                if value < 0:
                    sign = -sign
            after[2 * j + 1] ^= dout
        permuted = [after[SHUF_INV[h]] for h in range(16)]
        if _pack(permuted) != int(entry["after_perm"], 16):
            return {"ok": False, "message": f"round {entry.get('round')}: permutation mismatch"}
        prev = permuted
    metric = "probability_log2" if method == "differential" else "correlation_log2"
    data = {
        "ok": True,
        metric: round(log2_abs, 6),
        "active_sboxes": active,
        "rounds": expected,
    }
    if method == "linear":
        data["probability_log2"] = round(log2_abs, 6)
        data["correlation_sign"] = sign
    return data
