"""WARP differential/linear characteristic search.

WARP-128 is a 32-nibble type-2 generalized Feistel cipher:

    for j in 0..15:
        state[2j+1] ^= S(state[2j] ^ rk[j])
    state = permute(state)

The model is the same nibble-level DDT/LAT + permutation construction as TWINE,
with 32 nibbles instead of 16.  It is a characteristic search, not key recovery.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ortools.sat.python import cp_model

from ..ciphers.warp import PERM, SBOX
from .spn import build_ddt, build_lat

DDT = build_ddt(SBOX)
LAT = build_lat(SBOX)
PERM_INV = [0] * 32
for _i, _value in enumerate(PERM):
    PERM_INV[_value] = _i


def _nibbles(value: int) -> List[int]:
    return [(value >> (4 * (31 - i))) & 0xF for i in range(32)]


def _pack(cells: List[int]) -> int:
    out = 0
    for cell in cells:
        out = (out << 4) | (cell & 0xF)
    return out


@dataclass
class WarpResult:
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
            "cipher": "warp",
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


def _table(method: str, objective: str) -> List[Tuple[int, int, int]]:
    table = DDT if method == "differential" else LAT
    out = []
    for a in range(16):
        for b in range(16):
            value = table[a][b]
            if not value:
                continue
            if a == 0 and b == 0:
                cost = 0
            elif objective == "active":
                cost = 1
            elif method == "differential":
                cost = int(round(-math.log2(value / 16.0) * 1000))
            else:
                cost = int(round(-math.log2(abs(value) / 16.0) * 1000))
            out.append((a, b, cost))
    return out


def _build(rounds: int, method: str, objective: str,
           input_value: Optional[int], output_value: Optional[int]):
    if rounds < 1:
        raise ValueError("rounds must be >= 1")
    if objective not in ("weight", "active"):
        raise ValueError("objective must be 'weight' or 'active'")
    model = cp_model.CpModel()
    x: Dict[Tuple[int, int], Any] = {}
    for r in range(rounds + 1):
        for i in range(32):
            x[(r, i)] = model.NewIntVar(0, 15, f"x_{r}_{i}")
    costs = []
    table = _table(method, objective)
    xor_table = [(a, b, a ^ b) for a in range(16) for b in range(16)]
    for r in range(rounds):
        temp = [None] * 32
        for j in range(16):
            a = x[(r, 2 * j)]
            b = x[(r, 2 * j + 1)]
            s = model.NewIntVar(0, 15, f"s_{r}_{j}")
            cost = model.NewIntVar(0, 4000, f"c_{r}_{j}")
            out = model.NewIntVar(0, 15, f"o_{r}_{j}")
            if method == "differential":
                # Differential Feistel: odd ^= S(even), even unchanged
                model.AddAllowedAssignments([a, s, cost], table)
                model.AddAllowedAssignments([b, s, out], xor_table)
                temp[2 * j] = a
                temp[2 * j + 1] = out
            else:
                # Linear Feistel: odd mask invariant (dout = b), S-box input mask (din = s) XORed into even
                model.AddAllowedAssignments([s, b, cost], table)
                model.AddAllowedAssignments([a, s, out], xor_table)
                temp[2 * j] = out
                temp[2 * j + 1] = b
            costs.append(cost)
        for h in range(32):
            model.Add(x[(r + 1, h)] == temp[PERM_INV[h]])
    if input_value is not None:
        for i, value in enumerate(_nibbles(input_value)):
            model.Add(x[(0, i)] == value)
    else:
        model.Add(sum(x[(0, i)] for i in range(32)) >= 1)
    if output_value is not None:
        for i, value in enumerate(_nibbles(output_value)):
            model.Add(x[(rounds, i)] == value)
    else:
        model.Add(sum(x[(rounds, i)] for i in range(32)) >= 1)
    model.Add(sum(costs) >= 1)
    model.Minimize(sum(costs))
    return model, x


def _search(rounds: int, method: str, objective: str, timeout: float,
            workers: int, verbose: int, input_value: Optional[int],
            output_value: Optional[int]) -> WarpResult:
    t0 = time.time()
    try:
        model, x = _build(rounds, method, objective, input_value, output_value)
    except Exception as exc:
        return WarpResult(method, rounds, objective, "error", None, None, None,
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
        return WarpResult(method, rounds, objective, status, None, None, None,
                          None, None, [], elapsed, "no trail found")
    trail: List[Dict[str, Any]] = []
    active = 0
    log2_abs = 0.0
    sign = 1
    for r in range(rounds):
        cells = [solver.Value(x[(r, i)]) for i in range(32)]
        nxt = [solver.Value(x[(r + 1, i)]) for i in range(32)]
        temp = [nxt[PERM[i]] for i in range(32)]
        sboxes = []
        for j in range(16):
            if method == "differential":
                din = cells[2 * j]
                dout = temp[2 * j + 1] ^ cells[2 * j + 1]
            else:
                dout = cells[2 * j + 1]
                din = cells[2 * j] ^ temp[2 * j]
            value = (DDT if method == "differential" else LAT)[din][dout]
            if value == 0:
                raise RuntimeError(f"invalid {method} transition at round {r} sbox {j}")
            if din or dout:
                active += 1
            if method == "differential":
                log2_abs += math.log2(value / 16.0)
            else:
                log2_abs += math.log2(abs(value) / 16.0)
                if value < 0:
                    sign = -sign
            sboxes.append({"index": j, "din": din, "dout": dout, "value": value})
        trail.append({
            "round": r + 1,
            "input_diff" if method == "differential" else "input_mask": f"{_pack(cells):032x}",
            "after_sbox": f"{_pack(temp):032x}",
            "after_perm": f"{_pack(nxt):032x}",
            "active_sboxes": sum(1 for item in sboxes if item["din"]),
            "sboxes": sboxes,
        })
    in_value = _pack([solver.Value(x[(0, i)]) for i in range(32)])
    out_value = _pack([solver.Value(x[(rounds, i)]) for i in range(32)])
    result = WarpResult(
        method=method,
        rounds=rounds,
        objective=objective,
        status=status,
        active_sboxes=active,
        probability_log2=round(log2_abs, 6),
        correlation_sign=sign if method == "linear" else None,
        input_diff=f"{in_value:032x}",
        output_diff=f"{out_value:032x}",
        trail=trail,
        solve_seconds=elapsed,
    )
    verification = verify_trail(method, trail, rounds)
    result.verification = verification
    result.verified = bool(verification.get("ok"))
    return result


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           workers: int = 8, verbose: int = 0,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None) -> WarpResult:
    return _search(rounds, "differential", objective, timeout, workers, verbose,
                   input_diff, output_diff)


def search_linear(rounds: int, objective: str = "weight", timeout: float = 60.0,
                  workers: int = 8, verbose: int = 0,
                  input_mask: Optional[int] = None,
                  output_mask: Optional[int] = None) -> WarpResult:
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
        cells = _nibbles(int(entry[key], 16))
        if prev is not None and cells != prev:
            return {"ok": False, "message": f"round {entry.get('round')}: boundary mismatch"}
        after = cells[:]
        for item in entry.get("sboxes") or []:
            din = int(item["din"])
            dout = int(item["dout"])
            j = int(item["index"])
            if method == "differential":
                if din != cells[2 * j]:
                    return {"ok": False, "message": f"round {entry.get('round')}: input mismatch"}
            else:
                if dout != cells[2 * j + 1]:
                    return {"ok": False, "message": f"round {entry.get('round')}: output mask mismatch"}
            value = table[din][dout]
            if value == 0:
                return {"ok": False, "message": f"round {entry.get('round')}: invalid transition"}
            if din or dout:
                active += 1
            if method == "differential":
                log2_abs += math.log2(value / 16.0)
                after[2 * j + 1] ^= dout
            else:
                log2_abs += math.log2(abs(value) / 16.0)
                if value < 0:
                    sign = -sign
                after[2 * j] ^= din
        permuted = [0] * 32
        for i in range(32):
            permuted[PERM[i]] = after[i]
        if _pack(permuted) != int(entry["after_perm"], 16):
            return {"ok": False, "message": f"round {entry.get('round')}: permutation mismatch"}
        prev = permuted
    metric = "probability_log2" if method == "differential" else "correlation_log2"
    data = {"ok": True, metric: round(log2_abs, 6), "active_sboxes": active, "rounds": expected}
    if method == "linear":
        data["probability_log2"] = round(log2_abs, 6)
        data["correlation_sign"] = sign
    return data
