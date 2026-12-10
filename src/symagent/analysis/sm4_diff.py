"""SM4 differential characteristic search via OR-Tools CP-SAT.

The model tracks the four 32-bit words of SM4 as XOR differences.  Each round
applies:

    u   = x1 ^ x2 ^ x3
    y   = SBOX(u)                  # four parallel 8-bit S-boxes
    v   = y ^ ROL2(y) ^ ROL10(y) ^ ROL18(y) ^ ROL24(y)
    x4  = x0 ^ v

S-box transitions use the exact SM4 DDT.  The objective is the sum of
``-log2(DDT[din][dout] / 256)``; the ``active`` objective counts active S-boxes
instead.

Boundary: this is a differential *characteristic* search, not a differential
hull and not a key-recovery attack.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

from ortools.sat.python import cp_model

from ..ciphers.sm4_sbox import SBOX

MASK32 = 0xFFFFFFFF
WORD_BITS = 32


def _build_ddt() -> List[List[int]]:
    ddt = [[0] * 256 for _ in range(256)]
    for din in range(256):
        row = ddt[din]
        for x in range(256):
            row[SBOX[x] ^ SBOX[x ^ din]] += 1
    return ddt


DDT = _build_ddt()


@lru_cache(maxsize=2)
def transition_tuples(objective: str = "weight") -> List[Tuple[int, int, int]]:
    """Return (din, dout, cost) rows for the exact DDT.

    ``cost`` is scaled by 1000 for the CP-SAT integer objective.
    """
    tuples: List[Tuple[int, int, int]] = []
    for din in range(256):
        row = DDT[din]
        for dout, count in enumerate(row):
            if not count:
                continue
            if objective == "active":
                cost = 0 if din == 0 else 1
            else:
                cost = int(round(-math.log2(count / 256.0) * 1000))
            tuples.append((din, dout, cost))
    return tuples


def _xor2(model: cp_model.CpModel, a, b, out) -> None:
    for av in (0, 1):
        for bv in (0, 1):
            ov = av ^ bv
            model.AddBoolOr([
                a if av == 0 else a.Not(),
                b if bv == 0 else b.Not(),
                out.Not() if ov == 0 else out,
            ])


def _xor3(model: cp_model.CpModel, a, b, c, out) -> None:
    for av in (0, 1):
        for bv in (0, 1):
            for cv in (0, 1):
                ov = av ^ bv ^ cv
                model.AddBoolOr([
                    a if av == 0 else a.Not(),
                    b if bv == 0 else b.Not(),
                    c if cv == 0 else c.Not(),
                    out.Not() if ov == 0 else out,
                ])


def _rol32(value: int, n: int) -> int:
    return ((value << n) | (value >> (32 - n))) & MASK32


def _l_layer(value: int) -> int:
    return (value ^ _rol32(value, 2) ^ _rol32(value, 10)
            ^ _rol32(value, 18) ^ _rol32(value, 24)) & MASK32


def _words(value: int) -> List[int]:
    return [(value >> (32 * (3 - i))) & MASK32 for i in range(4)]


def _pack(words: List[int]) -> str:
    return "".join(f"{w & MASK32:08x}" for w in words)


def _state_bits(value: int) -> int:
    """Map a packed 128-bit state to the model's word/bit index order."""
    words = _words(value)
    return sum((words[w] & MASK32) << (32 * w) for w in range(4))


@dataclass
class Sm4Trail:
    rounds: int
    objective: str
    status: str
    weight: float
    active_sboxes: int
    input_diff: str
    output_diff: str
    trail: List[Dict[str, Any]]
    seconds: float

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": "sm4",
            "rounds": self.rounds,
            "objective": self.objective,
            "status": self.status,
            "weight": round(self.weight, 6),
            "probability_log2": round(-self.weight, 6),
            "active_sboxes": self.active_sboxes,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.seconds, 3),
            "note": "SM4 differential characteristic; not a key-recovery attack",
        }


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           workers: int = 8, input_diff: Optional[int] = None,
           output_diff: Optional[int] = None,
           min_weight: float = 0.0,
           blocked_states: Optional[List[List[int]]] = None) -> Sm4Trail:
    if rounds < 1:
        raise ValueError("rounds must be positive")
    if objective not in ("weight", "active"):
        raise ValueError("SM4 objective must be weight or active")
    start = time.time()
    model = cp_model.CpModel()
    R = rounds

    X = [[model.NewBoolVar(f"x{r}_{i}") for i in range(128)] for r in range(R + 1)]
    cost_terms = []
    dout_vars: List[List[Any]] = []

    # Block an already-enumerated state sequence.  A trail is uniquely
    # determined by its four 32-bit state words, so this is enough to force
    # CP-SAT to look for a genuinely different trail.
    for states in blocked_states or []:
        if len(states) != R + 1:
            continue
        literals = []
        for r, state in enumerate(states):
            bits = _state_bits(int(state))
            for i in range(128):
                literals.append(X[r][i].Not() if (bits >> i) & 1 else X[r][i])
        model.AddBoolOr(literals)

    for r in range(R):
        u = [model.NewBoolVar(f"u{r}_{i}") for i in range(32)]
        for i in range(32):
            _xor3(model, X[r][32 + i], X[r][64 + i], X[r][96 + i], u[i])
        tau = [model.NewBoolVar(f"tau{r}_{i}") for i in range(32)]
        dout_row = []
        for j in range(4):
            din = model.NewIntVar(0, 255, f"din{r}_{j}")
            dout = model.NewIntVar(0, 255, f"dout{r}_{j}")
            cost = model.NewIntVar(0, 8000, f"cost{r}_{j}")
            dout_bits = [model.NewBoolVar(f"dout{r}_{j}_{k}") for k in range(8)]
            model.Add(din == sum(u[8 * j + k] * (1 << k) for k in range(8)))
            model.Add(dout == sum(dout_bits[k] * (1 << k) for k in range(8)))
            model.AddAllowedAssignments([din, dout, cost], transition_tuples(objective))
            for k in range(8):
                model.Add(tau[8 * j + k] == dout_bits[k])
            cost_terms.append(cost)
            dout_row.append(dout)
        dout_vars.append(dout_row)

        v = [model.NewBoolVar(f"v{r}_{i}") for i in range(32)]
        for i in range(32):
            t1 = tau[(i - 2) % 32]
            t2 = tau[(i - 10) % 32]
            t3 = tau[(i - 18) % 32]
            t4 = tau[(i - 24) % 32]
            a = model.NewBoolVar(f"a{r}_{i}")
            b = model.NewBoolVar(f"b{r}_{i}")
            _xor3(model, tau[i], t1, t2, a)
            _xor3(model, a, t3, t4, v[i])

        x4 = [model.NewBoolVar(f"x4{r}_{i}") for i in range(32)]
        for i in range(32):
            _xor2(model, X[r][i], v[i], x4[i])
        for i in range(32):
            model.Add(X[r + 1][i] == X[r][32 + i])
            model.Add(X[r + 1][32 + i] == X[r][64 + i])
            model.Add(X[r + 1][64 + i] == X[r][96 + i])
            model.Add(X[r + 1][96 + i] == x4[i])

    if input_diff is not None:
        words = _words(int(input_diff))
        for w in range(4):
            for i in range(32):
                model.Add(X[0][32 * w + i] == ((words[w] >> i) & 1))
    else:
        model.Add(sum(X[0]) >= 1)
    if output_diff is not None:
        words = _words(int(output_diff))
        for w in range(4):
            for i in range(32):
                model.Add(X[R][32 * w + i] == ((words[w] >> i) & 1))
    else:
        model.Add(sum(X[R]) >= 1)
    if min_weight > 0:
        model.Add(sum(cost_terms) >= int(math.ceil(min_weight * 1000)))
    model.Minimize(sum(cost_terms))

    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = float(timeout)
    solver.parameters.num_search_workers = max(1, int(workers))
    status_code = solver.Solve(model)
    status = {
        cp_model.OPTIMAL: "optimal",
        cp_model.FEASIBLE: "feasible",
        cp_model.INFEASIBLE: "infeasible",
        cp_model.UNKNOWN: "timeout",
        cp_model.MODEL_INVALID: "invalid",
    }.get(status_code, "unknown")
    elapsed = time.time() - start
    if status not in ("optimal", "feasible"):
        return Sm4Trail(R, objective, status, math.inf, 0, "", "", [], elapsed)

    # Reconstruct states and verify the DDT/local updates while extracting.
    trail: List[Dict[str, Any]] = []
    words = [sum(solver.Value(X[0][32 * w + i]) << i for i in range(32)) for w in range(4)]
    input_words = list(words)
    total_logp = 0.0
    total_active = 0
    output_words = words
    for r in range(R):
        u_value = words[1] ^ words[2] ^ words[3]
        sboxes = []
        after_sbox = 0
        round_logp = 0.0
        for j in range(4):
            din = (u_value >> (8 * j)) & 0xFF
            dout = int(solver.Value(dout_vars[r][j]))
            count = DDT[din][dout]
            if count == 0:
                raise RuntimeError(f"round {r + 1} sbox {j}: invalid DDT transition")
            after_sbox |= dout << (8 * j)
            round_logp += math.log2(count / 256.0)
            if din:
                total_active += 1
            sboxes.append({"index": j, "din": din, "dout": dout, "count": count})
        after_l = _l_layer(after_sbox)
        x4 = words[0] ^ after_l
        total_logp += round_logp
        trail.append({
            "round": r + 1,
            "input_diff": _pack(words),
            "sbox_input": f"{u_value:08x}",
            "after_sbox": f"{after_sbox:08x}",
            "after_l": f"{after_l:08x}",
            "x4": f"{x4:08x}",
            "active_sboxes": sum(1 for s in sboxes if s["din"]),
            "sboxes": sboxes,
            "probability_log2": round(round_logp, 6),
        })
        words = [words[1], words[2], words[3], x4]
        output_words = list(words)

    # Structural check: every round's x4 must match x0 ^ L(after_sbox).
    for entry in trail:
        ws = _words(int(entry["input_diff"], 16))
        expected = ws[0] ^ _l_layer(int(entry["after_sbox"], 16))
        if expected != int(entry["x4"], 16):
            raise RuntimeError(f"round {entry['round']}: x4 mismatch")

    return Sm4Trail(
        rounds=R,
        objective=objective,
        status=status,
        weight=-total_logp,
        active_sboxes=total_active,
        input_diff=_pack(input_words),
        output_diff=_pack(output_words),
        trail=trail,
        seconds=elapsed,
    )


def verify_trail(trail: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Independently recompute DDT probabilities and the SM4 round relation."""
    if not trail:
        return {"ok": False, "message": "empty trail"}
    total_logp = 0.0
    active = 0
    previous: Optional[List[int]] = None
    input_words: Optional[List[int]] = None
    output_words: Optional[List[int]] = None
    for entry in trail:
        try:
            words = _words(int(entry["input_diff"], 16))
            after_sbox = int(entry["after_sbox"], 16)
            after_l = int(entry["after_l"], 16)
            x4 = int(entry["x4"], 16)
        except (KeyError, TypeError, ValueError) as exc:
            return {"ok": False, "message": f"round {entry.get('round')}: bad fields: {exc}"}
        if previous is not None and words != previous:
            return {"ok": False, "message": f"round {entry.get('round')}: state boundary mismatch"}
        if input_words is None:
            input_words = list(words)
        u_value = words[1] ^ words[2] ^ words[3]
        for sbox in entry.get("sboxes") or []:
            din = int(sbox["din"])
            dout = int(sbox["dout"])
            if din != ((u_value >> (8 * int(sbox["index"]))) & 0xFF):
                return {"ok": False, "message": f"round {entry.get('round')}: sbox input mismatch"}
            count = DDT[din][dout]
            if not count:
                return {"ok": False, "message": f"round {entry.get('round')}: zero DDT transition"}
            total_logp += math.log2(count / 256.0)
            if din:
                active += 1
        if _l_layer(after_sbox) != after_l:
            return {"ok": False, "message": f"round {entry.get('round')}: L mismatch"}
        if (words[0] ^ after_l) != x4:
            return {"ok": False, "message": f"round {entry.get('round')}: x4 mismatch"}
        previous = [words[1], words[2], words[3], x4]
        output_words = list(previous)
    return {
        "ok": True,
        "probability_log2": round(total_logp, 6),
        "weight": round(-total_logp, 6),
        "active_sboxes": active,
        "rounds": len(trail),
        "input_diff": _pack(input_words or []),
        "output_diff": _pack(output_words or []),
    }
