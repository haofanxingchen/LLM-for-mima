"""Bit-level differential-trail builder on top of CP-SAT.

The builder provides exact differential models for the primitives that the
generic SPN engine cannot express:

* ``add`` / ``add_const``: modular addition with the exact carry automaton;
* ``and_gate`` / ``or_gate``: Boolean AND/OR with the exact differential
  transition weight (0 when both inputs are inactive, 1 otherwise);
* ``sbox``: an arbitrary 8/5/4-bit S-box through its DDT;
* ``xor`` / permutations: GF(2)-linear wiring.

A model is a *characteristic* model: it selects one differential transition
per nonlinear operation and minimises the summed probability weight.  It is
not a hull/clustering model, and for adders whose two inputs are correlated
(e.g. HIGHT's ``x1 + f1(x0)``) it uses the standard ARX independence
assumption.  Each cipher module documents its boundary in ``model_boundary``.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ortools.sat.python import cp_model


SCALE = 1000


def _is_const(value: Any) -> bool:
    return isinstance(value, int)


@dataclass
class TrailResult:
    cipher: str
    rounds: int
    kind: str
    status: str
    probability_log2: float
    input_diff: str
    output_diff: str
    trail: List[Dict[str, Any]]
    seconds: float
    verified: bool = False
    verification: Dict[str, Any] = field(default_factory=dict)
    model_boundary: str = ""
    objective: str = "weight"
    message: str = ""
    active: int = 0
    solve_seconds: float = 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "differential",
            "kind": self.kind,
            "status": self.status,
            "rounds": self.rounds,
            "objective": self.objective,
            "probability_log2": round(self.probability_log2, 6),
            "weight": round(-self.probability_log2, 6),
            "active": self.active,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.solve_seconds, 3),
            "verified": self.verified,
            "verification": self.verification,
            "model_boundary": self.model_boundary,
            "message": self.message,
        }


class BitTrail:
    """CP-SAT model for one differential characteristic."""

    def __init__(self, name: str):
        self.name = name
        self.model = cp_model.CpModel()
        self.terms: List[Any] = []
        self.add_records: List[Dict[str, Any]] = []
        self.gate_records: List[Dict[str, Any]] = []
        self.sbox_records: List[Dict[str, Any]] = []
        self.bit_registry: Dict[str, Any] = {}
        self._serial = 0

    # ------------------------------------------------------------------
    # bits and linear wiring
    # ------------------------------------------------------------------
    def bit(self, label: str = "") -> Any:
        self._serial += 1
        name = label or f"b{self._serial}"
        var = self.model.NewBoolVar(name)
        self.bit_registry[name] = var
        return var

    def bits(self, count: int, label: str = "") -> List[Any]:
        return [self.bit(f"{label}_{i}" if label else "") for i in range(count)]

    def value(self, solver: cp_model.CpSolver, bit: Any) -> int:
        if _is_const(bit):
            return int(bit) & 1
        return int(solver.Value(bit))

    def xor(self, out: Any, *inputs: Any) -> Any:
        """Enforce ``out = XOR(inputs)`` (ints are constants)."""
        const = 0
        variables = []
        for item in inputs:
            if _is_const(item):
                const ^= int(item) & 1
            else:
                variables.append(item)
        if not variables:
            self.model.Add(out == const)
        elif len(variables) == 1:
            self.model.Add(out == (variables[0].Not() if const else variables[0]))
        else:
            # XOR(vars) XOR out == const
            literals = list(variables)
            literals.append(out.Not() if const == 0 else out)
            self.model.AddBoolXOr(literals)
        return out

    def xor_bit(self, *inputs: Any, label: str = "") -> Any:
        out = self.bit(label)
        return self.xor(out, *inputs)

    def apply_permutation(self, output_bits: Sequence[Any], input_bits: Sequence[Any]) -> None:
        """``output[i] = input[perm[i]]`` style wiring, given equal lengths."""
        for out, src in zip(output_bits, input_bits):
            self.model.Add(out == src)

    # ------------------------------------------------------------------
    # Boolean nonlinear gates
    # ------------------------------------------------------------------
    def _bool_gate(self, out: Any, a: Any, b: Any, kind: str) -> Any:
        active = self.model.NewBoolVar(f"{kind}_{self._serial}")
        self._serial += 1
        rows = [
            (0, 0, 0, 0),
            (0, 1, 0, 1),
            (0, 1, 1, 1),
            (1, 0, 0, 1),
            (1, 0, 1, 1),
            (1, 1, 0, 1),
            (1, 1, 1, 1),
        ]
        self.model.AddAllowedAssignments([a, b, out, active], rows)
        self.terms.append(SCALE * active)
        self.gate_records.append({"kind": kind, "a": a, "b": b, "out": out, "active": active})
        return out

    def and_gate(self, out: Any, a: Any, b: Any) -> Any:
        return self._bool_gate(out, a, b, "and")

    def or_gate(self, out: Any, a: Any, b: Any) -> Any:
        return self._bool_gate(out, a, b, "or")

    def and3_gate(self, out: Any, a: Any, b: Any, c: Any) -> Any:
        """Three-input AND as two binary gates (exact, weight adds)."""
        mid = self.bit("and3_mid")
        self.and_gate(mid, a, b)
        return self.and_gate(out, mid, c)

    # ------------------------------------------------------------------
    # modular addition
    # ------------------------------------------------------------------
    @staticmethod
    def _add_rows(constant_bit: Optional[int]) -> List[Tuple[int, ...]]:
        """Allowed (carry, dx[, dy], dz, next_carry, weight) transitions."""
        rows: List[Tuple[int, ...]] = []
        if constant_bit is None:
            options = [(x, y) for x in (0, 1) for y in (0, 1)]
            for carry in range(4):
                c1, c2 = carry & 1, (carry >> 1) & 1
                for dx in (0, 1):
                    for dy in (0, 1):
                        for dz in (0, 1):
                            counts: Dict[int, int] = {}
                            for x, y in options:
                                z = x ^ y ^ c1
                                x2 = x ^ dx
                                y2 = y ^ dy
                                z2 = x2 ^ y2 ^ c2
                                if (z ^ z2) != dz:
                                    continue
                                n1 = (x + y + c1) >> 1
                                n2 = (x2 + y2 + c2) >> 1
                                next_carry = n1 | (n2 << 1)
                                counts[next_carry] = counts.get(next_carry, 0) + 1
                            for next_carry, count in counts.items():
                                if dx == 0 and dy == 0 and dz == 0:
                                    weight = 0
                                else:
                                    weight = int(round((2 - math.log2(count)) * SCALE))
                                rows.append((carry, dx, dy, dz, next_carry, weight))
        else:
            y = int(constant_bit) & 1
            for carry in range(4):
                c1, c2 = carry & 1, (carry >> 1) & 1
                for dx in (0, 1):
                    for dz in (0, 1):
                        counts = {}
                        for x in (0, 1):
                            z = x ^ y ^ c1
                            x2 = x ^ dx
                            z2 = x2 ^ y ^ c2
                            if (z ^ z2) != dz:
                                continue
                            n1 = (x + y + c1) >> 1
                            n2 = (x2 + y + c2) >> 1
                            next_carry = n1 | (n2 << 1)
                            counts[next_carry] = counts.get(next_carry, 0) + 1
                        for next_carry, count in counts.items():
                            if dx == 0 and dz == 0:
                                weight = 0
                            else:
                                weight = int(round((1 - math.log2(count)) * SCALE))
                            rows.append((carry, dx, dz, next_carry, weight))
        return rows

    def add(self, a_bits: Sequence[Any], b_bits: Sequence[Any], *,
            label: str = "") -> List[Any]:
        n = len(a_bits)
        if len(b_bits) != n:
            raise ValueError("add operands must have equal width")
        out = self.bits(n, f"{label}_sum" if label else "sum")
        prev = self.model.NewIntVar(0, 3, f"{label}_carry0")
        self.model.Add(prev == 0)
        for i in range(n):
            nxt = self.model.NewIntVar(0, 3, f"{label}_carry{i + 1}")
            weight = self.model.NewIntVar(0, 2 * SCALE, f"{label}_w{i}")
            rows = self._add_rows(None)
            self.model.AddAllowedAssignments(
                [prev, a_bits[i], b_bits[i], out[i], nxt, weight],
                rows,
            )
            self.terms.append(weight)
            self.add_records.append({
                "label": label, "bit": i, "carry": prev,
                "next": nxt, "weight": weight,
                "dx": a_bits[i], "dy": b_bits[i], "dz": out[i],
                "constant": None,
            })
            prev = nxt
        return out

    def add_const(self, a_bits: Sequence[Any], constant: int, *,
                  label: str = "") -> List[Any]:
        n = len(a_bits)
        out = self.bits(n, f"{label}_sum" if label else "sum")
        prev = self.model.NewIntVar(0, 3, f"{label}_carry0")
        self.model.Add(prev == 0)
        for i in range(n):
            nxt = self.model.NewIntVar(0, 3, f"{label}_carry{i + 1}")
            weight = self.model.NewIntVar(0, SCALE, f"{label}_w{i}")
            y = (constant >> i) & 1
            rows = self._add_rows(y)
            self.model.AddAllowedAssignments(
                [prev, a_bits[i], out[i], nxt, weight],
                rows,
            )
            self.terms.append(weight)
            self.add_records.append({
                "label": label, "bit": i, "carry": prev,
                "next": nxt, "weight": weight,
                "dx": a_bits[i], "dz": out[i],
                "constant": y,
            })
            prev = nxt
        return out

    def sub(self, a_bits: Sequence[Any], b_bits: Sequence[Any], *,
            label: str = "") -> List[Any]:
        """``a - b`` using the exact two's-complement carry automaton.

        The model uses the actual bits of ``b`` as an operand, so it is a
        difference model for the subtraction operation; the borrow automaton
        is the standard complement of the addition automaton.
        """
        n = len(a_bits)
        out = self.bits(n, f"{label}_sub" if label else "sub")
        borrow = self.model.NewIntVar(0, 3, f"{label}_borrow0")
        self.model.Add(borrow == 0)
        for i in range(n):
            nxt = self.model.NewIntVar(0, 3, f"{label}_borrow{i + 1}")
            weight = self.model.NewIntVar(0, 2 * SCALE, f"{label}_w{i}")
            rows = []
            for state in range(4):
                c1, c2 = state & 1, (state >> 1) & 1
                for da in (0, 1):
                    for db in (0, 1):
                        for dout in (0, 1):
                            counts: Dict[int, int] = {}
                            for a in (0, 1):
                                for b in (0, 1):
                                    diff = a - b - c1
                                    out_bit = diff & 1
                                    n1 = 1 if diff < 0 else 0
                                    a2 = a ^ da
                                    b2 = b ^ db
                                    diff2 = a2 - b2 - c2
                                    out2 = diff2 & 1
                                    n2 = 1 if diff2 < 0 else 0
                                    if (out_bit ^ out2) != dout:
                                        continue
                                    next_state = n1 | (n2 << 1)
                                    counts[next_state] = counts.get(next_state, 0) + 1
                            for next_state, count in counts.items():
                                if da == 0 and db == 0 and dout == 0:
                                    w = 0
                                else:
                                    w = int(round((2 - math.log2(count)) * SCALE))
                                rows.append((state, da, db, dout, next_state, w))
            self.model.AddAllowedAssignments(
                [borrow, a_bits[i], b_bits[i], out[i], nxt, weight],
                rows,
            )
            self.terms.append(weight)
            self.add_records.append({
                "label": label, "bit": i, "carry": borrow,
                "next": nxt, "weight": weight,
                "dx": a_bits[i], "dy": b_bits[i], "dz": out[i],
                "constant": None, "op": "sub",
            })
            borrow = nxt
            borrow = nxt
        return out

    # ------------------------------------------------------------------
    # S-box
    # ------------------------------------------------------------------
    def sbox(self, in_bits: Sequence[Any], out_bits: Sequence[Any],
             ddt: Sequence[Sequence[int]], *, label: str = "",
             objective: str = "weight") -> None:
        n = len(in_bits)
        if len(out_bits) != n or len(ddt) != (1 << n):
            raise ValueError("S-box width mismatch")
        din = self.model.NewIntVar(0, (1 << n) - 1, f"{label}_in")
        dout = self.model.NewIntVar(0, (1 << n) - 1, f"{label}_out")
        self.model.Add(din == sum((1 << i) * in_bits[i] for i in range(n)))
        self.model.Add(dout == sum((1 << i) * out_bits[i] for i in range(n)))
        rows = []
        for a in range(1 << n):
            for b in range(1 << n):
                count = int(ddt[a][b])
                if count <= 0:
                    continue
                if objective == "active":
                    weight = 0 if a == 0 else SCALE
                else:
                    weight = int(round((n - math.log2(count)) * SCALE))
                rows.append((a, b, weight))
        weight_var = self.model.NewIntVar(0, n * SCALE, f"{label}_w")
        self.model.AddAllowedAssignments([din, dout, weight_var], rows)
        self.terms.append(weight_var)
        self.sbox_records.append({
            "label": label, "din": din, "dout": dout,
            "weight": weight_var, "bits": n, "ddt": ddt,
        })

    # ------------------------------------------------------------------
    # solve / extract
    # ------------------------------------------------------------------
    def solve(self, timeout: float = 60.0, workers: int = 8) -> Tuple[str, cp_model.CpSolver]:
        self.model.Minimize(sum(self.terms) if self.terms else 0)
        solver = cp_model.CpSolver()
        solver.parameters.max_time_in_seconds = float(timeout)
        solver.parameters.num_search_workers = int(workers)
        status = solver.Solve(self.model)
        names = {
            cp_model.OPTIMAL: "optimal",
            cp_model.FEASIBLE: "feasible",
            cp_model.INFEASIBLE: "infeasible",
            cp_model.MODEL_INVALID: "invalid",
            cp_model.UNKNOWN: "unknown",
        }
        self.status_name = names.get(status, "unknown")
        return self.status_name, solver

    @staticmethod
    def _sub_dp(da: int, db: int, dout: int, bits: int) -> Tuple[float, bool]:
        dp: Dict[int, int] = {0: 1}
        for i in range(bits):
            ndp: Dict[int, int] = {}
            dab = (da >> i) & 1
            dbb = (db >> i) & 1
            doutb = (dout >> i) & 1
            for state, count in dp.items():
                c1, c2 = state & 1, (state >> 1) & 1
                for a in (0, 1):
                    for b in (0, 1):
                        diff = a - b - c1
                        out_bit = diff & 1
                        n1 = 1 if diff < 0 else 0
                        a2 = a ^ dab
                        b2 = b ^ dbb
                        diff2 = a2 - b2 - c2
                        out2 = diff2 & 1
                        n2 = 1 if diff2 < 0 else 0
                        if (out_bit ^ out2) != doutb:
                            continue
                        nxt = n1 | (n2 << 1)
                        ndp[nxt] = ndp.get(nxt, 0) + count
            dp = ndp
        count = sum(dp.values())
        if count == 0:
            return 0.0, False
        return math.log2(count / (4 ** bits)), True

    @staticmethod
    def _add_dp(dx: int, dy: int, dz: int, bits: int,
                constant: bool) -> Tuple[float, bool]:
        dp: Dict[int, int] = {0: 1}
        for i in range(bits):
            ndp: Dict[int, int] = {}
            db = (dx >> i) & 1
            zb = (dz >> i) & 1
            dyb = (dy >> i) & 1
            if constant:
                options = [(x, dyb) for x in (0, 1)]
            else:
                options = [(x, y) for x in (0, 1) for y in (0, 1)]
            for carry, count in dp.items():
                c1, c2 = carry & 1, (carry >> 1) & 1
                for x, y in options:
                    x2 = x ^ db
                    y2 = y if constant else (y ^ dyb)
                    z = x ^ y ^ c1
                    z2 = x2 ^ y2 ^ c2
                    if (z ^ z2) != zb:
                        continue
                    n1 = (x + y + c1) >> 1
                    n2 = (x2 + y2 + c2) >> 1
                    nxt = n1 | (n2 << 1)
                    ndp[nxt] = ndp.get(nxt, 0) + count
            dp = ndp
        count = sum(dp.values())
        if count == 0:
            return 0.0, False
        total = (2 if constant else 4) ** bits
        return math.log2(count / total), True

    def exact_probability_log2(self, solver: cp_model.CpSolver) -> Tuple[float, int]:
        """Exact differential probability of the selected characteristic.

        Each modular addition is summed over all carry paths (the true
        differential probability), rather than taking the single carry path
        selected by the CP-SAT model.  This avoids under-counting zero
        differences and makes the reported probability a valid upper-bound
        on the characteristic probability under the standard independent
        addend assumption.
        """
        if getattr(self, "status_name", "") not in ("optimal", "feasible"):
            return 0.0, 0
        total = 0.0
        active = 0
        for record in self.gate_records:
            if solver.Value(record["active"]):
                total -= 1.0
                active += 1
        for record in self.sbox_records:
            din = solver.Value(record["din"])
            dout = solver.Value(record["dout"])
            count = int(record["ddt"][din][dout])
            if count <= 0:
                raise RuntimeError(f"S-box {record['label']} has zero DDT entry")
            total -= record["bits"] - math.log2(count)
            if din:
                active += 1
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for record in self.add_records:
            groups.setdefault(record["label"], []).append(record)
        for label, records in groups.items():
            records = sorted(records, key=lambda r: r["bit"])
            bits = len(records)
            dx = 0
            dz = 0
            dy = 0
            for record in records:
                i = record["bit"]
                dx |= solver.Value(record["dx"]) << i
                dz |= solver.Value(record["dz"]) << i
                if record["constant"] is None:
                    dy |= solver.Value(record["dy"]) << i
                else:
                    dy |= int(record["constant"]) << i
            if records[0].get("op") == "sub":
                logp, ok = self._sub_dp(dx, dy, dz, bits)
            else:
                logp, ok = self._add_dp(dx, dy, dz, bits, records[0]["constant"] is not None)
            if not ok:
                raise RuntimeError(f"add trail {label} is invalid")
            total += logp
            if dx or dz or (records[0]["constant"] is None and dy):
                active += 1
        return total, active

    def probability_log2(self, solver: cp_model.CpSolver) -> Tuple[float, int]:
        total = 0.0
        active = 0
        for record in self.gate_records:
            if solver.Value(record["active"]):
                total -= 1.0
                active += 1
        for record in self.add_records:
            carry = int(solver.Value(record["carry"]))
            nxt = int(solver.Value(record["next"]))
            dx = int(solver.Value(record["dx"]))
            dz = int(solver.Value(record["dz"]))
            c1, c2 = carry & 1, (carry >> 1) & 1
            if record["constant"] is None:
                dy = int(solver.Value(record["dy"]))
                options = [(x, y) for x in (0, 1) for y in (0, 1)]
                total_choices = 4
            else:
                dy = int(record["constant"])
                options = [(x, dy) for x in (0, 1)]
                total_choices = 2
            count = 0
            for x, y in options:
                y2 = y if record["constant"] is not None else (y ^ dy)
                z = x ^ y ^ c1
                z2 = (x ^ dx) ^ y2 ^ c2
                if (z ^ z2) != dz:
                    continue
                n1 = (x + y + c1) >> 1
                n2 = ((x ^ dx) + y2 + c2) >> 1
                if (n1 | (n2 << 1)) == nxt:
                    count += 1
            if count <= 0:
                raise RuntimeError(f"add trail {record['label']} has zero count")
            total -= math.log2(total_choices / count)
        for record in self.sbox_records:
            din = solver.Value(record["din"])
            dout = solver.Value(record["dout"])
            count = int(record["ddt"][din][dout])
            if count <= 0:
                raise RuntimeError(f"S-box {record['label']} has zero DDT entry")
            total -= record["bits"] - math.log2(count)
            if din:
                active += 1
        return total, active
