"""LBlock differential/linear characteristic search.

LBlock is a 32-round Feistel cipher with eight different 4-bit S-boxes.  The
round function is

    (L, R) -> (F(L) ^ ROL32(R, 8), L)

where ``F`` applies SBOX[source] to nibble ``source = P[i]`` and writes the
result to output nibble ``i``.  Key addition and rotation constants vanish in
XOR differences and linear masks, so the CP-SAT model only needs the eight
DDT/LAT tables, the nibble permutation P, and the word rotation.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ortools.sat.python import cp_model

from ..ciphers.lblock import P, SBOX
from .spn import build_ddt, build_lat

DDT = [build_ddt(table) for table in SBOX]
LAT = [build_lat(table) for table in SBOX]


def _nibbles(word: int) -> List[int]:
    return [(word >> (4 * i)) & 0xF for i in range(8)]


def _pack(cells: List[int]) -> int:
    return sum((cell & 0xF) << (4 * i) for i, cell in enumerate(cells))


def _state_hex(left: int, right: int) -> str:
    return f"{left & 0xFFFFFFFF:08x}{right & 0xFFFFFFFF:08x}"


def _parse_state(value: int) -> Tuple[int, int]:
    return (value >> 32) & 0xFFFFFFFF, value & 0xFFFFFFFF


@dataclass
class LblockResult:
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
            "cipher": "lblock",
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


def _diff_table(index: int, objective: str) -> List[Tuple[int, int, int]]:
    table = DDT[index]
    out = []
    for din in range(16):
        for dout in range(16):
            count = table[din][dout]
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


def _linear_table(index: int, objective: str) -> List[Tuple[int, int, int]]:
    table = LAT[index]
    out = []
    for u in range(16):
        for v in range(16):
            value = table[u][v]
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


def _build(rounds: int, method: str, objective: str,
           input_value: Optional[int], output_value: Optional[int]):
    if rounds < 1:
        raise ValueError("rounds must be >= 1")
    if objective not in ("weight", "active"):
        raise ValueError("objective must be 'weight' or 'active'")
    model = cp_model.CpModel()
    x: Dict[Tuple[str, int, int], Any] = {}
    for r in range(rounds + 1):
        for i in range(8):
            x[("l", r, i)] = model.NewIntVar(0, 15, f"l_{r}_{i}")
            x[("r", r, i)] = model.NewIntVar(0, 15, f"r_{r}_{i}")
    costs = []
    tables = _diff_table if method == "differential" else _linear_table
    xor_table = [(a, b, a ^ b) for a in range(16) for b in range(16)]
    for r in range(rounds):
        for i in range(8):
            source = P[i]
            din = x[("l", r, source)]
            s = model.NewIntVar(0, 15, f"s_{r}_{i}")
            cost = model.NewIntVar(0, 4000, f"cost_{r}_{i}")
            model.AddAllowedAssignments([din, s, cost], tables(source, objective))
            rotated = x[("r", r, (i - 2) % 8)]
            nl = model.NewIntVar(0, 15, f"nl_{r}_{i}")
            model.AddAllowedAssignments([s, rotated, nl], xor_table)
            model.Add(x[("l", r + 1, i)] == nl)
            model.Add(x[("r", r + 1, i)] == x[("l", r, i)])
            costs.append(cost)

    if input_value is not None:
        left, right = _parse_state(input_value)
        for i, value in enumerate(_nibbles(left)):
            model.Add(x[("l", 0, i)] == value)
        for i, value in enumerate(_nibbles(right)):
            model.Add(x[("r", 0, i)] == value)
    else:
        model.Add(sum(x[k] for k in x if k[1] == 0) >= 1)
    if output_value is not None:
        # ciphertext order is (right, left)
        right, left = _parse_state(output_value)
        for i, value in enumerate(_nibbles(left)):
            model.Add(x[("l", rounds, i)] == value)
        for i, value in enumerate(_nibbles(right)):
            model.Add(x[("r", rounds, i)] == value)
    else:
        model.Add(sum(x[k] for k in x if k[1] == rounds) >= 1)
    model.Add(sum(costs) >= 1)
    model.Minimize(sum(costs))
    return model, x


def _search(rounds: int, method: str, objective: str, timeout: float,
            workers: int, verbose: int, input_value: Optional[int],
            output_value: Optional[int]) -> LblockResult:
    t0 = time.time()
    try:
        model, x = _build(rounds, method, objective, input_value, output_value)
    except Exception as exc:
        return LblockResult(method, rounds, objective, "error", None, None, None,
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
        return LblockResult(method, rounds, objective, status, None, None, None,
                            None, None, [], elapsed, "no trail found")
    trail: List[Dict[str, Any]] = []
    active = 0
    log2_abs = 0.0
    sign = 1
    for r in range(rounds):
        left = [solver.Value(x[("l", r, i)]) for i in range(8)]
        right = [solver.Value(x[("r", r, i)]) for i in range(8)]
        new_left = [solver.Value(x[("l", r + 1, i)]) for i in range(8)]
        new_right = [solver.Value(x[("r", r + 1, i)]) for i in range(8)]
        sboxes = []
        for i in range(8):
            source = P[i]
            din = left[source]
            dout = new_left[i] ^ right[(i - 2) % 8]
            table = DDT[source] if method == "differential" else LAT[source]
            value = table[din][dout]
            if value == 0:
                raise RuntimeError(f"invalid {method} transition at round {r} sbox {i}")
            if din:
                active += 1
            if method == "differential":
                log2_abs += math.log2(value / 16.0)
            else:
                log2_abs += math.log2(abs(value) / 16.0)
                if value < 0:
                    sign = -sign
            sboxes.append({"index": i, "source": source, "din": din, "dout": dout,
                           "value": value})
        trail.append({
            "round": r + 1,
            "input_diff" if method == "differential" else "input_mask":
                _state_hex(_pack(left), _pack(right)),
            "after_round": _state_hex(_pack(new_left), _pack(new_right)),
            "active_sboxes": sum(1 for item in sboxes if item["din"]),
            "sboxes": sboxes,
        })
    left0 = _pack([solver.Value(x[("l", 0, i)]) for i in range(8)])
    right0 = _pack([solver.Value(x[("r", 0, i)]) for i in range(8)])
    leftR = _pack([solver.Value(x[("l", rounds, i)]) for i in range(8)])
    rightR = _pack([solver.Value(x[("r", rounds, i)]) for i in range(8)])
    result = LblockResult(
        method=method,
        rounds=rounds,
        objective=objective,
        status=status,
        active_sboxes=active,
        probability_log2=round(log2_abs, 6),
        correlation_sign=sign if method == "linear" else None,
        input_diff=_state_hex(left0, right0),
        output_diff=_state_hex(rightR, leftR),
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
           output_diff: Optional[int] = None) -> LblockResult:
    return _search(rounds, "differential", objective, timeout, workers, verbose,
                   input_diff, output_diff)


def search_linear(rounds: int, objective: str = "weight", timeout: float = 60.0,
                  workers: int = 8, verbose: int = 0,
                  input_mask: Optional[int] = None,
                  output_mask: Optional[int] = None) -> LblockResult:
    return _search(rounds, "linear", objective, timeout, workers, verbose,
                   input_mask, output_mask)


def verify_trail(method: str, trail: List[Dict[str, Any]],
                 rounds: Optional[int] = None) -> Dict[str, Any]:
    if not trail:
        return {"ok": False, "message": "empty trail"}
    expected = rounds if rounds is not None else len(trail)
    if len(trail) != expected:
        return {"ok": False, "message": "trail length does not match rounds"}
    tables = DDT if method == "differential" else LAT
    log2_abs = 0.0
    sign = 1
    active = 0
    prev = None
    for entry in trail:
        key = "input_diff" if method == "differential" else "input_mask"
        state = int(entry[key], 16)
        left, right = _parse_state(state)
        left_cells = _nibbles(left)
        right_cells = _nibbles(right)
        if prev is not None and (left_cells, right_cells) != prev:
            return {"ok": False, "message": f"round {entry.get('round')}: boundary mismatch"}
        new_left = [0] * 8
        for item in entry.get("sboxes") or []:
            i = int(item["index"])
            source = int(item["source"])
            din = int(item["din"])
            dout = int(item["dout"])
            if din != left_cells[source]:
                return {"ok": False, "message": f"round {entry.get('round')}: S-box input mismatch"}
            value = tables[source][din][dout]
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
            new_left[i] = dout ^ right_cells[(i - 2) % 8]
        new_right = left_cells
        if _state_hex(_pack(new_left), _pack(new_right)) != entry["after_round"]:
            return {"ok": False, "message": f"round {entry.get('round')}: round mismatch"}
        prev = (new_left, new_right)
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
