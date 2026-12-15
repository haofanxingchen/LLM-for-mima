"""Linear-trail search for ARX primitives (Alzette and CHAM).

The module models modular addition with an exact linear-correlation carry
automaton: for fixed input/output masks and carry transition, the Walsh sum
over one bit is in {-4,-2,0,2,4}; |S|=4 contributes weight 0, |S|=2 contributes
weight 1, and S=0 is forbidden.  Linear operations (XOR, rotations, constants)
are modeled by linear mask-wire constraints.

The CP-SAT objective minimizes the selected carry-path weight.  The reported
correlation is then recomputed from the selected masks with an exact dynamic
program over all carry paths for each addition.  This is a characteristic model
(standard ARX linear-trail independence), not a full linear-hull sum.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ortools.sat.python import cp_model

MASK32 = 0xFFFFFFFF


def add_linear_corr(a: int, b: int, c: int, bits: int) -> float:
    """Exact signed correlation of the bit masks (a,b,c) for x+y mod 2^bits."""
    dp = [1, 0]  # signed sums indexed by carry-in
    for i in range(bits):
        ai = (a >> i) & 1
        bi = (b >> i) & 1
        ci = (c >> i) & 1
        ndp = [0, 0]
        for carry in (0, 1):
            val = dp[carry]
            if val == 0:
                continue
            for x in (0, 1):
                for y in (0, 1):
                    z = x ^ y ^ carry
                    nc = (x + y + carry) >> 1
                    sign = -1 if ((ai & x) ^ (bi & y) ^ (ci & z)) else 1
                    ndp[nc] += val * sign
        dp = ndp
    return (dp[0] + dp[1]) / float(1 << (2 * bits))


def _add_rows() -> List[Tuple[int, int, int, int, int, int]]:
    rows: List[Tuple[int, int, int, int, int, int]] = []
    for carry in (0, 1):
        for a in (0, 1):
            for b in (0, 1):
                for c in (0, 1):
                    sums: Dict[int, int] = {0: 0, 1: 0}
                    for x in (0, 1):
                        for y in (0, 1):
                            z = x ^ y ^ carry
                            nc = (x + y + carry) >> 1
                            sign = -1 if ((a & x) ^ (b & y) ^ (c & z)) else 1
                            sums[nc] += sign
                    for nc, value in sums.items():
                        if value:
                            weight = int(round((2.0 - math.log2(abs(value))) * 1000))
                            rows.append((carry, a, b, c, nc, weight))
    return rows


ADD_ROWS = _add_rows()


def pull_rol(mask: int, amount: int, bits: int) -> int:
    """Mask on the input x induced by ``mask`` on rol(x, amount)."""
    amount %= bits
    out = 0
    for j in range(bits):
        if (mask >> ((j + amount) % bits)) & 1:
            out |= 1 << j
    return out


def pull_ror(mask: int, amount: int, bits: int) -> int:
    return pull_rol(mask, (bits - amount) % bits, bits)


def _int_from_bits(solver: cp_model.CpSolver, bits: Sequence[Any]) -> int:
    value = 0
    for i, bit in enumerate(bits):
        if isinstance(bit, int):
            if bit & 1:
                value |= 1 << i
        elif solver.Value(bit):
            value |= 1 << i
    return value


@dataclass
class ArxLinearResult:
    cipher: str
    rounds: int
    status: str
    correlation_log2: float
    input_mask: str
    output_mask: str
    trail: List[Dict[str, Any]]
    seconds: float
    active: int = 0
    verified: bool = False
    verification: Dict[str, Any] = field(default_factory=dict)
    model_boundary: str = ""
    message: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "linear",
            "kind": "linear-characteristic",
            "status": self.status,
            "rounds": self.rounds,
            "objective": "weight",
            "correlation_log2": round(self.correlation_log2, 6),
            "probability_log2": round(self.correlation_log2, 6),
            "input_mask": self.input_mask,
            "output_mask": self.output_mask,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.seconds, 3),
            "active": self.active,
            "verified": self.verified,
            "verification": self.verification,
            "model_boundary": self.model_boundary,
            "message": self.message,
        }


class _Wire:
    def __init__(self, mask: List[Any], wire_id: int = -1, label: str = "", kind: str = ""):
        self.mask = mask
        self.uses: List[List[Any]] = []
        self.id = wire_id
        self.label = label
        self.kind = kind


class LinearTrail:
    def __init__(self, bits: int):
        self.bits = bits
        self.model = cp_model.CpModel()
        self.terms: List[Any] = []
        self.wires: List[_Wire] = []
        self.add_records: List[Dict[str, Any]] = []
        self.and_records: List[Dict[str, Any]] = []
        self.events: List[Dict[str, Any]] = []
        self.terminal_masks: List[List[Any]] = []
        self._serial = 0

    def _mask(self, label: str) -> List[Any]:
        out = []
        for i in range(self.bits):
            self._serial += 1
            out.append(self.model.NewBoolVar(f"{label}_{i}"))
        return out

    def _wire(self, label: str, kind: str) -> _Wire:
        wire = _Wire(self._mask(label), len(self.wires), label, kind)
        self.wires.append(wire)
        return wire

    def new_input(self, label: str) -> _Wire:
        wire = self._wire(label, "input")
        self.events.append({"op": "input", "wire": wire.id, "label": label})
        return wire

    def _append_use(self, wire: _Wire, source: Sequence[Any]) -> List[Any]:
        use = self._mask("use")
        for i in range(self.bits):
            self.model.Add(use[i] == source[i])
        wire.uses.append(use)
        return use

    def rot(self, wire: _Wire, amount: int, label: str, direction: str = "rol") -> _Wire:
        out = self._wire(label, "rot")
        if direction == "rol":
            req = [out.mask[(j + amount) % self.bits] for j in range(self.bits)]
        else:
            req = [out.mask[(j - amount) % self.bits] for j in range(self.bits)]
        self._append_use(wire, req)
        self.events.append({
            "op": "rot", "input": wire.id, "output": out.id,
            "amount": int(amount), "direction": direction, "label": label,
        })
        return out

    def identity(self, wire: _Wire, label: str) -> _Wire:
        out = self._wire(label, "identity")
        self._append_use(wire, out.mask)
        self.events.append({
            "op": "identity", "input": wire.id, "output": out.id, "label": label,
        })
        return out

    def xor(self, left: _Wire, right: Optional[_Wire], label: str) -> _Wire:
        out = self._wire(label, "xor")
        self._append_use(left, out.mask)
        if right is not None:
            self._append_use(right, out.mask)
        self.events.append({
            "op": "xor", "inputs": [left.id] + ([right.id] if right is not None else []),
            "output": out.id, "label": label,
        })
        return out

    def add(self, left: _Wire, right: _Wire, label: str) -> _Wire:
        out = self._wire(label, "add")
        ux = self._mask(f"{label}_ux")
        uy = self._mask(f"{label}_uy")
        left.uses.append(ux)
        right.uses.append(uy)
        prev = self.model.NewBoolVar(f"{label}_carry0")
        self.model.Add(prev == 0)
        for i in range(self.bits):
            nxt = self.model.NewBoolVar(f"{label}_carry{i + 1}")
            w = self.model.NewIntVar(0, 2000, f"{label}_w{i}")
            self.model.AddAllowedAssignments(
                [prev, ux[i], uy[i], out.mask[i], nxt, w], ADD_ROWS
            )
            self.terms.append(w)
            prev = nxt
        self.add_records.append({
            "label": label, "a": ux, "b": uy, "c": out.mask,
            "left": left.id, "right": right.id, "out": out.id,
        })
        self.events.append({
            "op": "add", "left": left.id, "right": right.id, "output": out.id,
            "record": len(self.add_records) - 1, "label": label,
        })
        return out

    def shift(self, wire: _Wire, amount: int, label: str, direction: str = "shl") -> _Wire:
        """Linear mask propagation through a logical left/right shift."""
        amount = int(amount)
        out = self._wire(label, "shift")
        if direction == "shl":
            req = [out.mask[j + amount] if j + amount < self.bits else 0 for j in range(self.bits)]
        else:
            req = [out.mask[j - amount] if j >= amount else 0 for j in range(self.bits)]
        self._append_use(wire, req)
        self.events.append({
            "op": "shift", "input": wire.id, "output": out.id,
            "amount": amount, "direction": direction, "label": label,
        })
        return out

    def and_const(self, left: _Wire, constant: int, label: str) -> _Wire:
        """Bitwise AND with a known constant word (mask propagation is linear).

        Output bits with constant bit 0 are constant zero (their output mask
        bit imposes no input constraint); constant bit 1 copies the input mask.
        """
        out = self._wire(label, "and_const")
        value = int(constant) & ((1 << self.bits) - 1)
        req = [out.mask[j] if ((value >> j) & 1) else 0 for j in range(self.bits)]
        self._append_use(left, req)
        self.events.append({
            "op": "and_const", "input": left.id, "output": out.id,
            "value": value, "label": label,
        })
        return out

    def and_linear(self, left: _Wire, right: _Wire, label: str) -> _Wire:
        """Linear approximation of a bitwise AND gate.

        For z = x & y, an output mask bit c=1 has correlation +-1/2 and
        allows independent input masks a,b on x,y (sign = -1 when a=b=1).
        With c=0 the only nonzero approximation has a=b=0 (correlation 1).
        The objective weight is 1 per active AND gate (scaled by 1000 to
        share the same integer objective units as modular-addition rows).
        """
        out = self._wire(label, "and")
        ua = self._mask(f"{label}_a")
        ub = self._mask(f"{label}_b")
        left.uses.append(ua)
        right.uses.append(ub)
        for i in range(self.bits):
            self.model.Add(ua[i] <= out.mask[i])
            self.model.Add(ub[i] <= out.mask[i])
            self.terms.append(1000 * out.mask[i])
        self.and_records.append({
            "label": label, "a": ua, "b": ub, "c": out.mask,
            "left": left.id, "right": right.id, "out": out.id,
        })
        self.events.append({
            "op": "and", "left": left.id, "right": right.id, "output": out.id,
            "record": len(self.and_records) - 1, "label": label,
        })
        return out

    def terminal(self, wire: _Wire, label: str) -> List[Any]:
        out = self._mask(label)
        wire.uses.append(out)
        idx = len(self.terminal_masks)
        self.terminal_masks.append(out)
        self.events.append({
            "op": "terminal", "wire": wire.id, "mask_index": idx, "label": label,
        })
        return out

    def verify_extracted(self, solver: "cp_model.CpSolver") -> Dict[str, Any]:
        """Independent wire-use / gate replay over solver-extracted masks.

        This does not trust the solver objective: it re-checks every wire's
        mask-parity equation, every modular-addition correlation and every
        linear-AND approximation from the extracted bit masks.
        """
        wire_masks = [_int_from_bits(solver, wire.mask) for wire in self.wires]
        add_values = []
        for rec in self.add_records:
            add_values.append({
                "label": rec["label"],
                "left": rec["left"], "right": rec["right"], "out": rec["out"],
                "a": _int_from_bits(solver, rec["a"]),
                "b": _int_from_bits(solver, rec["b"]),
                "c": _int_from_bits(solver, rec["c"]),
            })
        and_values = []
        for rec in self.and_records:
            and_values.append({
                "label": rec["label"],
                "left": rec["left"], "right": rec["right"], "out": rec["out"],
                "a": _int_from_bits(solver, rec["a"]),
                "b": _int_from_bits(solver, rec["b"]),
                "c": _int_from_bits(solver, rec["c"]),
            })
        terminal_values = [
            _int_from_bits(solver, mask) for mask in self.terminal_masks
        ]
        uses = [0] * len(self.wires)
        ok = True
        total_log2 = 0.0
        sign = 1
        weight_units = 0
        details_add = []
        details_and = []
        details_sboxes = []
        for event in self.events:
            op = event["op"]
            if op == "input":
                continue
            if op == "rot":
                out_mask = wire_masks[event["output"]]
                amount = event["amount"] % self.bits
                if event["direction"] == "rol":
                    req_bits = [out_mask >> ((j + amount) % self.bits) & 1 for j in range(self.bits)]
                else:
                    req_bits = [out_mask >> ((j - amount) % self.bits) & 1 for j in range(self.bits)]
                req = sum(bit << j for j, bit in enumerate(req_bits))
                uses[event["input"]] ^= req
            elif op == "identity":
                uses[event["input"]] ^= wire_masks[event["output"]]
            elif op == "xor":
                out_mask = wire_masks[event["output"]]
                for wid in event["inputs"]:
                    uses[wid] ^= out_mask
            elif op == "add":
                rec = add_values[event["record"]]
                c = rec["c"]
                if c != wire_masks[event["output"]]:
                    ok = False
                uses[event["left"]] ^= rec["a"]
                uses[event["right"]] ^= rec["b"]
                corr = add_linear_corr(rec["a"], rec["b"], c, self.bits)
                if corr == 0:
                    ok = False
                else:
                    total_log2 += math.log2(abs(corr))
                    if corr < 0:
                        sign = -sign
                    weight_units += int(round(-math.log2(abs(corr)) * 1000))
                details_add.append({
                    "label": rec["label"],
                    "a_mask": f"{rec['a']:0{(self.bits + 3) // 4}x}",
                    "b_mask": f"{rec['b']:0{(self.bits + 3) // 4}x}",
                    "c_mask": f"{c:0{(self.bits + 3) // 4}x}",
                    "correlation": corr,
                    "correlation_log2": None if corr == 0 else round(math.log2(abs(corr)), 6),
                })
            elif op == "shift":
                out_mask = wire_masks[event["output"]]
                amount = int(event["amount"])
                if event["direction"] == "shl":
                    req_bits = [
                        (out_mask >> (j + amount)) & 1 if j + amount < self.bits else 0
                        for j in range(self.bits)
                    ]
                else:
                    req_bits = [
                        (out_mask >> (j - amount)) & 1 if j >= amount else 0
                        for j in range(self.bits)
                    ]
                uses[event["input"]] ^= sum(bit << j for j, bit in enumerate(req_bits))
            elif op == "and_const":
                out_mask = wire_masks[event["output"]]
                uses[event["input"]] ^= out_mask & int(event["value"])
            elif op == "and":
                rec = and_values[event["record"]]
                c = rec["c"]
                if c != wire_masks[event["output"]]:
                    ok = False
                if (rec["a"] & ~c) or (rec["b"] & ~c):
                    ok = False
                uses[event["left"]] ^= rec["a"]
                uses[event["right"]] ^= rec["b"]
                active = c.bit_count()
                neg = (rec["a"] & rec["b"]).bit_count() & 1
                total_log2 -= active
                weight_units += active * 1000
                if neg:
                    sign = -sign
                details_and.append({
                    "label": rec["label"],
                    "a_mask": f"{rec['a']:0{(self.bits + 3) // 4}x}",
                    "b_mask": f"{rec['b']:0{(self.bits + 3) // 4}x}",
                    "c_mask": f"{c:0{(self.bits + 3) // 4}x}",
                    "active": active,
                    "sign": -1 if neg else 1,
                })
            elif op == "sbox":
                in_wire = event["input"]
                out_mask = wire_masks[event["output"]]
                byte_bits = int(event.get("byte_bits", 8))
                byte_mask = (1 << byte_bits) - 1
                lat = event.get("lat")
                in_mask = 0
                for rec in event["records"]:
                    a = _int_from_bits(solver, rec["a_bits"])
                    byte_index = int(rec["byte"])
                    b = (out_mask >> (byte_bits * byte_index)) & byte_mask
                    in_mask |= a << (byte_bits * byte_index)
                    val = int(lat[a][b]) if lat is not None else 0
                    if not val:
                        ok = False
                    else:
                        total_log2 += math.log2(abs(val) / float(1 << byte_bits))
                        if val < 0:
                            sign = -sign
                    details_sboxes.append({
                        "label": rec.get("label", ""),
                        "byte": byte_index,
                        "din": a,
                        "dout": b,
                        "lat": val,
                        "correlation_log2": None if not val else round(
                            math.log2(abs(val) / float(1 << byte_bits)), 6
                        ),
                    })
                uses[in_wire] ^= in_mask
            elif op == "terminal":
                uses[event["wire"]] ^= terminal_values[event["mask_index"]]
        bad_wires = []
        for wid, (wire, used) in enumerate(zip(self.wires, uses)):
            if wire_masks[wid] != used:
                ok = False
                if len(bad_wires) < 12:
                    bad_wires.append({
                        "id": wid, "label": wire.label, "kind": wire.kind,
                        "mask": wire_masks[wid], "uses": used,
                    })
        return {
            "ok": bool(ok),
            "wire_mismatches": bad_wires,
            "correlation_log2": round(total_log2, 6),
            "correlation_sign": sign,
            "weight_units": weight_units,
            "wire_masks": [f"{m:0{(self.bits + 3) // 4}x}" for m in wire_masks],
            "terminals": [f"{m:0{(self.bits + 3) // 4}x}" for m in terminal_values],
            "additions": details_add,
            "and_gates": details_and,
            "sboxes": details_sboxes,
        }

    def finalize(self, input_wires: Sequence[_Wire], output_masks: Sequence[Sequence[Any]]) -> None:
        for wire in self.wires:
            for i in range(self.bits):
                uses = [use[i] for use in wire.uses]
                if not uses:
                    self.model.Add(wire.mask[i] == 0)
                elif len(uses) == 1:
                    self.model.Add(wire.mask[i] == uses[0])
                else:
                    self.model.AddBoolXOr(uses + [wire.mask[i].Not()])
        self.model.AddBoolOr([bit for wire in input_wires for bit in wire.mask])
        self.model.AddBoolOr([bit for mask in output_masks for bit in mask])

    def solve(self, timeout: float, workers: int = 8) -> Tuple[str, cp_model.CpSolver]:
        if self.terms:
            self.model.Minimize(sum(self.terms))
        else:
            self.model.Minimize(0)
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
        return names.get(status, "unknown"), solver

    def exact_correlation_log2(
        self, solver: cp_model.CpSolver
    ) -> Tuple[float, int, bool, List[Dict[str, Any]]]:
        total = 0.0
        ok = True
        records = []
        for rec in self.add_records:
            a = _int_from_bits(solver, rec["a"])
            b = _int_from_bits(solver, rec["b"])
            c = _int_from_bits(solver, rec["c"])
            corr = add_linear_corr(a, b, c, self.bits)
            if corr == 0:
                ok = False
            else:
                total += math.log2(abs(corr))
            records.append({
                "label": rec["label"],
                "a_mask": f"{a:0{self.bits // 4}x}",
                "b_mask": f"{b:0{self.bits // 4}x}",
                "c_mask": f"{c:0{self.bits // 4}x}",
                "correlation": corr,
                "correlation_log2": None if corr == 0 else round(math.log2(abs(corr)), 6),
            })
        return total, len(records), ok, records


# ---------------------------------------------------------------------------
# Alzette
# ---------------------------------------------------------------------------
ALZETTE_ROUNDS = ((31, 24), (17, 17), (0, 31), (24, 16))


def _verify_alzette(
    rounds: int,
    round_state_masks: List[List[int]],
    output_masks: List[int],
    adds: List[Dict[str, int]],
) -> Tuple[bool, float]:
    """Verify linear mask propagation and addition correlations for Alzette.

    State masks are [x_mask, y_mask] at the start of each round; ``adds``
    stores per-round A (x operand), B (ror(y) operand), C (x+y result).  The
    y_new mask is the y_mask of the next round (or output_masks[1] for the
    last round).
    """
    total = 0.0
    ok = True
    for r in range(rounds):
        x_mask, y_mask = round_state_masks[r]
        a, b, c = adds[r]["a"], adds[r]["b"], adds[r]["c"]
        y_new = round_state_masks[r + 1][1] if r + 1 < rounds else output_masks[1]
        ry, rx = ALZETTE_ROUNDS[r]
        # x before round is only used in this addition for r=0; for r>0 the
        # wire is the previous x_add and its uses are split between the
        # previous y_new XOR (pull_ror) and this addition operand A_r.
        if r == 0:
            if x_mask != a:
                ok = False
        else:
            prev_c = adds[r - 1]["c"]
            if x_mask != prev_c:
                ok = False
        # y_new = y_old ^ ror(x_add, rx): the x_add use is pull_ror(y_new);
        # the remaining x_add use is next round's addition operand (or the
        # terminal output mask on the last round).
        next_x_use = adds[r + 1]["a"] if r + 1 < rounds else output_masks[0]
        req_xadd = pull_ror(y_new, rx, 32)
        if (req_xadd ^ next_x_use) != c:
            ok = False
        # y_old total mask = (mask on ror(y_old,ry)) pulled back XOR y_new use.
        if (pull_ror(b, ry, 32) ^ y_new) != y_mask:
            ok = False
        corr = add_linear_corr(a, b, c, 32)
        if corr == 0:
            ok = False
        else:
            total += math.log2(abs(corr))
    return ok, total


def alzette_search(rounds: int = 4, timeout: float = 120.0,
                   workers: int = 8) -> ArxLinearResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 4))
    trail = LinearTrail(32)
    x = trail.new_input("x")
    y = trail.new_input("y")
    inputs = [x, y]
    entries = []
    for r in range(rounds):
        x_before, y_before = x, y
        ry, rx = ALZETTE_ROUNDS[r]
        y_rot = trail.rot(y, ry, f"r{r}_yrot", "ror")
        x_add = trail.add(x, y_rot, f"r{r}_xadd")
        y_rot_x = trail.rot(x_add, rx, f"r{r}_xrot", "ror")
        y_new = trail.xor(y, y_rot_x, f"r{r}_ynew")
        entries.append({
            "round": r + 1,
            "x_before": x_before, "y_before": y_before,
            "x_add": x_add, "y_new": y_new,
            "add_record": trail.add_records[-1],
        })
        x, y = x_add, y_new
    out_x = trail.terminal(x, "out_x")
    out_y = trail.terminal(y, "out_y")
    trail.finalize(inputs, [out_x, out_y])
    status, solver = trail.solve(timeout=timeout, workers=workers)
    if status not in ("optimal", "feasible"):
        return ArxLinearResult(
            cipher="alzette", rounds=rounds, status=status,
            correlation_log2=0.0, input_mask="", output_mask="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status},
            model_boundary="first N rounds of the 4-round Alzette ARX box",
            message="no linear trail found",
        )
    logp, _, corr_ok, add_records = trail.exact_correlation_log2(solver)
    output_masks = [_int_from_bits(solver, out_x), _int_from_bits(solver, out_y)]
    input_masks = [_int_from_bits(solver, inputs[0].mask), _int_from_bits(solver, inputs[1].mask)]
    round_states = []
    adds = []
    per_round = []
    for entry in entries:
        round_states.append([
            _int_from_bits(solver, entry["x_before"].mask),
            _int_from_bits(solver, entry["y_before"].mask),
        ])
        rec = entry["add_record"]
        add = {
            "a": _int_from_bits(solver, rec["a"]),
            "b": _int_from_bits(solver, rec["b"]),
            "c": _int_from_bits(solver, rec["c"]),
        }
        adds.append(add)
        per_round.append({
            "round": entry["round"],
            "x_mask": f"{round_states[-1][0]:08x}",
            "y_mask": f"{round_states[-1][1]:08x}",
            "x_add_mask": f"{add['c']:08x}",
            "y_new_mask": f"{_int_from_bits(solver, entry['y_new'].mask):08x}",
        })
    ok, vtotal = _verify_alzette(rounds, round_states, output_masks, adds)
    verification = {
        "ok": bool(ok and corr_ok and abs(vtotal - logp) < 1e-6),
        "correlation_log2": round(vtotal, 6),
        "rounds": rounds,
        "additions": add_records,
    }
    return ArxLinearResult(
        cipher="alzette", rounds=rounds, status=status,
        correlation_log2=logp,
        input_mask=f"{input_masks[0]:08x}{input_masks[1]:08x}",
        output_mask=f"{output_masks[0]:08x}{output_masks[1]:08x}",
        trail=per_round, seconds=time.time() - t0,
        active=len(add_records),
        verified=verification["ok"],
        verification=verification,
        model_boundary="first N rounds of the 4-round Alzette ARX box; characteristic linear trail",
        message="exact addition linear-correlation carry automaton; correlation recomputed from selected masks",
    )


# ---------------------------------------------------------------------------
# SPECK
# ---------------------------------------------------------------------------
SPECK_ROT = {16: (7, 2), 32: (8, 3)}


def _verify_speck(
    rounds: int,
    word_bits: int,
    state_masks: List[List[int]],
    output_masks: List[int],
    adds: List[Dict[str, int]],
) -> Tuple[bool, float]:
    alpha, beta = SPECK_ROT[word_bits]
    total = 0.0
    ok = True
    for r in range(rounds):
        x_mask, y_mask = state_masks[r]
        a, b, c = adds[r]["a"], adds[r]["b"], adds[r]["c"]
        y_next = state_masks[r + 1][1] if r + 1 < rounds else output_masks[1]
        if r == 0:
            if x_mask != pull_ror(a, alpha, word_bits):
                ok = False
        else:
            # x_r is the previous x_add wire: its uses are the previous
            # y_new XOR (mask Y_r) and this round's add operand pulled
            # through ror(x, alpha).
            if x_mask != (pull_ror(a, alpha, word_bits) ^ y_mask):
                ok = False
        # y_old uses: current add operand B and rol(y,beta) for y_new.
        if y_mask != (b ^ pull_rol(y_next, beta, word_bits)):
            ok = False
        next_x_use = adds[r + 1]["a"] if r + 1 < rounds else None
        next_use = pull_ror(next_x_use, alpha, word_bits) if next_x_use is not None else output_masks[0]
        if c != (y_next ^ next_use):
            ok = False
        corr = add_linear_corr(a, b, c, word_bits)
        if corr == 0:
            ok = False
        else:
            total += math.log2(abs(corr))
    return ok, total


def speck_search(rounds: int = 6, word_bits: int = 32,
                 timeout: float = 120.0, workers: int = 8) -> ArxLinearResult:
    t0 = time.time()
    word_bits = int(word_bits)
    if word_bits not in SPECK_ROT:
        raise ValueError("SPECK linear model supports word sizes 16 and 32")
    alpha, beta = SPECK_ROT[word_bits]
    max_rounds = 22 if word_bits == 16 else 27
    rounds = max(1, min(int(rounds), max_rounds))
    trail = LinearTrail(word_bits)
    x = trail.new_input("x")
    y = trail.new_input("y")
    inputs = [x, y]
    entries = []
    for r in range(rounds):
        x_before, y_before = x, y
        x_rot = trail.rot(x, alpha, f"r{r}_xrot", "ror")
        x_add = trail.add(x_rot, y, f"r{r}_xadd")
        y_rot = trail.rot(y, beta, f"r{r}_yrot", "rol")
        y_new = trail.xor(y_rot, x_add, f"r{r}_ynew")
        entries.append({
            "round": r + 1, "x_before": x_before, "y_before": y_before,
            "x_add": x_add, "y_new": y_new, "add_record": trail.add_records[-1],
        })
        x, y = x_add, y_new
    out_x = trail.terminal(x, "out_x")
    out_y = trail.terminal(y, "out_y")
    trail.finalize(inputs, [out_x, out_y])
    status, solver = trail.solve(timeout=timeout, workers=workers)
    if status not in ("optimal", "feasible"):
        return ArxLinearResult(
            cipher="speck", rounds=rounds, status=status,
            correlation_log2=0.0, input_mask="", output_mask="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status},
            model_boundary=f"first N of {max_rounds} SPECK rounds; characteristic linear trail",
            message="no linear trail found",
        )
    logp, _, corr_ok, add_records = trail.exact_correlation_log2(solver)
    input_masks = [_int_from_bits(solver, inputs[0].mask), _int_from_bits(solver, inputs[1].mask)]
    output_masks = [_int_from_bits(solver, out_x), _int_from_bits(solver, out_y)]
    state_masks = []
    adds = []
    per_round = []
    for entry in entries:
        state_masks.append([
            _int_from_bits(solver, entry["x_before"].mask),
            _int_from_bits(solver, entry["y_before"].mask),
        ])
        rec = entry["add_record"]
        add = {
            "a": _int_from_bits(solver, rec["a"]),
            "b": _int_from_bits(solver, rec["b"]),
            "c": _int_from_bits(solver, rec["c"]),
        }
        adds.append(add)
        per_round.append({
            "round": entry["round"],
            "x_mask": f"{state_masks[-1][0]:0{word_bits // 4}x}",
            "y_mask": f"{state_masks[-1][1]:0{word_bits // 4}x}",
            "x_add_mask": f"{add['c']:0{word_bits // 4}x}",
        })
    ok, vtotal = _verify_speck(rounds, word_bits, state_masks, output_masks, adds)
    verification = {
        "ok": bool(ok and corr_ok and abs(vtotal - logp) < 1e-6),
        "correlation_log2": round(vtotal, 6),
        "rounds": rounds,
        "word_bits": word_bits,
        "additions": add_records,
    }
    width = word_bits // 4
    return ArxLinearResult(
        cipher="speck", rounds=rounds, status=status,
        correlation_log2=logp,
        input_mask=f"{input_masks[0]:0{width}x}{input_masks[1]:0{width}x}",
        output_mask=f"{output_masks[0]:0{width}x}{output_masks[1]:0{width}x}",
        trail=per_round, seconds=time.time() - t0,
        active=len(add_records),
        verified=verification["ok"],
        verification=verification,
        model_boundary=f"first N of {max_rounds} SPECK rounds; characteristic linear trail",
        message="exact addition linear-correlation carry automaton; correlation recomputed from selected masks",
    )


# ---------------------------------------------------------------------------
# CHAM
# ---------------------------------------------------------------------------
def _verify_cham(
    rounds: int,
    state_masks: List[List[int]],
    output_masks: List[int],
    adds: List[Dict[str, int]],
    rot_in: List[int],
    rot_out: List[int],
) -> Tuple[bool, float]:
    total = 0.0
    ok = True
    for r in range(rounds):
        s = state_masks[r]
        a, b, c = adds[r]["a"], adds[r]["b"], adds[r]["c"]
        new_mask = state_masks[r + 1][3] if r + 1 < rounds else output_masks[3]
        # x0 at this round may also be used by the previous round's shifted
        # x1; relation across rounds is checked through the x1 equation below.
        if c != pull_rol(new_mask, rot_out[r], 32):
            ok = False
        if r == 0:
            if s[0] != a:
                ok = False
        else:
            prev = adds[r - 1]
            if s[0] != (pull_rol(prev["b"], rot_in[r - 1], 32) ^ a):
                ok = False
        next_use = adds[r + 1]["a"] if r + 1 < rounds else output_masks[0]
        if s[1] != (pull_rol(b, rot_in[r], 32) ^ next_use):
            ok = False
        corr = add_linear_corr(a, b, c, 32)
        if corr == 0:
            ok = False
        else:
            total += math.log2(abs(corr))
    # Final shift slots: x2 and x3 are not consumed by the last round's ops.
    last = state_masks[rounds - 1]
    if last[2] != output_masks[1] or last[3] != output_masks[2]:
        ok = False
    return ok, total


def cham_search(rounds: int = 2, timeout: float = 120.0,
                workers: int = 8) -> ArxLinearResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 12))
    trail = LinearTrail(32)
    state = [trail.new_input(f"x{i}") for i in range(4)]
    inputs = list(state)
    entries = []
    rot_in: List[int] = []
    rot_out: List[int] = []
    for r in range(rounds):
        before = list(state)
        r_in = 1 if r % 2 == 0 else 8
        r_out = 8 if r % 2 == 0 else 1
        rot_in.append(r_in)
        rot_out.append(r_out)
        x1_rot = trail.rot(state[1], r_in, f"r{r}_x1rot", "rol")
        t = trail.add(state[0], x1_rot, f"r{r}_add")
        new = trail.rot(t, r_out, f"r{r}_new", "rol")
        entries.append({
            "round": r + 1,
            "state": before,
            "t": t,
            "new": new,
            "add_record": trail.add_records[-1],
        })
        state = [state[1], state[2], state[3], new]
    out_masks = [trail.terminal(wire, f"out{i}") for i, wire in enumerate(state)]
    trail.finalize(inputs, out_masks)
    status, solver = trail.solve(timeout=timeout, workers=workers)
    if status not in ("optimal", "feasible"):
        return ArxLinearResult(
            cipher="cham", rounds=rounds, status=status,
            correlation_log2=0.0, input_mask="", output_mask="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status},
            model_boundary="first N CHAM-128/128 rounds; characteristic linear trail",
            message="no linear trail found",
        )
    logp, _, corr_ok, add_records = trail.exact_correlation_log2(solver)
    input_masks = [_int_from_bits(solver, wire.mask) for wire in inputs]
    output_masks_int = [_int_from_bits(solver, mask) for mask in out_masks]
    state_masks = []
    adds = []
    per_round = []
    for entry in entries:
        state_masks.append([_int_from_bits(solver, wire.mask) for wire in entry["state"]])
        rec = entry["add_record"]
        add = {
            "a": _int_from_bits(solver, rec["a"]),
            "b": _int_from_bits(solver, rec["b"]),
            "c": _int_from_bits(solver, rec["c"]),
        }
        adds.append(add)
        per_round.append({
            "round": entry["round"],
            "state_mask": "".join(f"{m:08x}" for m in state_masks[-1]),
            "new_mask": f"{_int_from_bits(solver, entry['new'].mask):08x}",
        })
    ok, vtotal = _verify_cham(rounds, state_masks, output_masks_int, adds, rot_in, rot_out)
    verification = {
        "ok": bool(ok and corr_ok and abs(vtotal - logp) < 1e-6),
        "correlation_log2": round(vtotal, 6),
        "rounds": rounds,
        "additions": add_records,
    }
    return ArxLinearResult(
        cipher="cham", rounds=rounds, status=status,
        correlation_log2=logp,
        input_mask="".join(f"{m:08x}" for m in input_masks),
        output_mask="".join(f"{m:08x}" for m in output_masks_int),
        trail=per_round, seconds=time.time() - t0,
        active=len(add_records),
        verified=verification["ok"],
        verification=verification,
        model_boundary="first N CHAM-128/128 rounds; characteristic linear trail",
        message="exact addition linear-correlation carry automaton; correlation recomputed from selected masks",
    )
# ---------------------------------------------------------------------------
# LEA
# ---------------------------------------------------------------------------
def lea_search(rounds: int = 6, timeout: float = 120.0,
               workers: int = 8) -> ArxLinearResult:
    t0 = time.time()
    max_rounds = 24  # LEA-128; LEA-192/256 share the same round function prefix
    rounds = max(1, min(int(rounds), max_rounds))
    trail = LinearTrail(32)
    state = [trail.new_input(f"x{i}") for i in range(4)]
    inputs = list(state)
    entries = []
    for r in range(rounds):
        before = list(state)
        t0_wire = trail.add(state[0], state[1], f"r{r}_add0")
        new0 = trail.rot(t0_wire, 9, f"r{r}_rot0", "rol")
        t1_wire = trail.add(state[1], state[2], f"r{r}_add1")
        new1 = trail.rot(t1_wire, 5, f"r{r}_rot1", "ror")
        t2_wire = trail.add(state[2], state[3], f"r{r}_add2")
        new2 = trail.rot(t2_wire, 3, f"r{r}_rot2", "ror")
        entries.append({
            "round": r + 1, "before": before, "after": [new0, new1, new2, state[0]],
            "adds": trail.add_records[-3:],
        })
        state = [new0, new1, new2, state[0]]
    out_masks = [trail.terminal(wire, f"out{i}") for i, wire in enumerate(state)]
    trail.finalize(inputs, out_masks)
    status, solver = trail.solve(timeout=timeout, workers=workers)
    if status not in ("optimal", "feasible"):
        return ArxLinearResult(
            cipher="lea", rounds=rounds, status=status,
            correlation_log2=0.0, input_mask="", output_mask="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status},
            model_boundary=f"first N of {max_rounds} LEA rounds; characteristic linear trail",
            message="no linear trail found",
        )
    verif = trail.verify_extracted(solver)
    input_masks = [_int_from_bits(solver, w.mask) for w in inputs]
    output_masks = [_int_from_bits(solver, m) for m in out_masks]
    per_round = []
    add_by_label = {item["label"]: item for item in verif.get("additions", [])}
    for entry in entries:
        before_vals = [_int_from_bits(solver, w.mask) for w in entry["before"]]
        add_rows = []
        for rec in entry["adds"]:
            row = add_by_label.get(rec["label"])
            if row:
                add_rows.append({
                    "label": rec["label"],
                    "a_mask": row["a_mask"], "b_mask": row["b_mask"],
                    "c_mask": row["c_mask"],
                    "correlation": row["correlation"],
                    "correlation_log2": row["correlation_log2"],
                })
        per_round.append({
            "round": entry["round"],
            "state_mask": "".join(f"{m:08x}" for m in before_vals),
            "adds": add_rows,
        })
    per_round_log2 = round(
        sum(float(r["correlation_log2"]) for e in per_round for r in e["adds"]), 6
    )
    verification = {
        "ok": bool(verif.get("ok") and verif.get("correlation_log2") == per_round_log2),
        "correlation_log2": verif.get("correlation_log2"),
        "correlation_sign": verif.get("correlation_sign"),
        "rounds": rounds,
        "additions": verif.get("additions", []),
        "wire_count": len(trail.wires),
    }
    return ArxLinearResult(
        cipher="lea", rounds=rounds, status=status,
        correlation_log2=float(verif.get("correlation_log2") or 0.0),
        input_mask="".join(f"{m:08x}" for m in input_masks),
        output_mask="".join(f"{m:08x}" for m in output_masks),
        trail=per_round, seconds=time.time() - t0,
        active=len(trail.add_records),
        verified=verification["ok"],
        verification=verification,
        model_boundary=f"first N of {max_rounds} LEA rounds; characteristic linear trail",
        message="exact addition linear-correlation carry automaton; generic wire-use replay verification",
    )


# ---------------------------------------------------------------------------
# SPARX
# ---------------------------------------------------------------------------
def _sparx_apply_linear(trail: LinearTrail, state: List[_Wire], words: int, r: int) -> List[_Wire]:
    if words == 4:
        s0, s1, s2, s3 = state
        t01 = trail.xor(s0, s1, f"r{r}_l2_x01")
        tmp = trail.rot(t01, 8, f"r{r}_l2_rot", "rol")
        x2 = trail.xor(s2, s0, f"r{r}_l2_x20")
        s2n = trail.xor(x2, tmp, f"r{r}_l2_s2")
        x3 = trail.xor(s3, s1, f"r{r}_l2_x31")
        s3n = trail.xor(x3, tmp, f"r{r}_l2_s3")
        return [s2n, s3n, s0, s1]
    s0, s1, s2, s3, s4, s5, s6, s7 = state
    acc = trail.xor(s0, s1, f"r{r}_l4_x01")
    acc = trail.xor(acc, s2, f"r{r}_l4_x012")
    acc = trail.xor(acc, s3, f"r{r}_l4_x0123")
    tmp = trail.rot(acc, 8, f"r{r}_l4_rot", "rol")
    s4n = trail.xor(trail.xor(s4, s2, f"r{r}_l4_s4a"), tmp, f"r{r}_l4_s4")
    s5n = trail.xor(trail.xor(s5, s1, f"r{r}_l4_s5a"), tmp, f"r{r}_l4_s5")
    s6n = trail.xor(trail.xor(s6, s0, f"r{r}_l4_s6a"), tmp, f"r{r}_l4_s6")
    s7n = trail.xor(trail.xor(s7, s3, f"r{r}_l4_s7a"), tmp, f"r{r}_l4_s7")
    return [s4n, s5n, s6n, s7n, s0, s1, s2, s3]


def sparx_search(rounds: int = 3, words: int = 4, timeout: float = 120.0,
                 workers: int = 8) -> ArxLinearResult:
    t0 = time.time()
    words = int(words)
    if words not in (4, 8):
        raise ValueError("SPARX linear model supports words=4 (SPARX-64/128) or 8 (SPARX-128/128)")
    branches = words // 2
    rps = 3 if words == 4 else 4
    max_rounds = 8 * rps  # SPARX-64/128: 24; SPARX-128/128: 32 (128/256 adds 2 steps)
    rounds = max(1, min(int(rounds), max_rounds))
    trail = LinearTrail(16)
    state = [trail.new_input(f"x{i}") for i in range(words)]
    inputs = list(state)
    entries = []
    for r in range(rounds):
        before = list(state)
        new_state = list(state)
        adds = []
        for b in range(branches):
            left = state[2 * b]
            right = state[2 * b + 1]
            left_rot = trail.rot(left, 9, f"r{r}_b{b}_lrot", "rol")
            left_new = trail.add(left_rot, right, f"r{r}_b{b}_add")
            adds.append(trail.add_records[-1])
            right_rot = trail.rot(right, 2, f"r{r}_b{b}_rrot", "rol")
            right_new = trail.xor(right_rot, left_new, f"r{r}_b{b}_rxor")
            new_state[2 * b] = left_new
            new_state[2 * b + 1] = right_new
        state = new_state
        linear_applied = False
        if (r + 1) % rps == 0:
            state = _sparx_apply_linear(trail, state, words, r)
            linear_applied = True
        entries.append({
            "round": r + 1, "before": before, "after": state,
            "adds": adds, "linear_applied": linear_applied,
        })
    out_masks = [trail.terminal(wire, f"out{i}") for i, wire in enumerate(state)]
    trail.finalize(inputs, out_masks)
    status, solver = trail.solve(timeout=timeout, workers=workers)
    boundary = (
        f"first N of {max_rounds} ARX rounds (SPARX-64/128, 3 ARX rounds per step + L2); characteristic linear trail"
        if words == 4 else
        f"first N of {max_rounds} ARX rounds (SPARX-128/128; SPARX-128/256 prefix, 4 ARX rounds per step + L4); characteristic linear trail"
    )
    if status not in ("optimal", "feasible"):
        return ArxLinearResult(
            cipher="sparx", rounds=rounds, status=status,
            correlation_log2=0.0, input_mask="", output_mask="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status},
            model_boundary=boundary, message="no linear trail found",
        )
    verif = trail.verify_extracted(solver)
    input_masks = [_int_from_bits(solver, w.mask) for w in inputs]
    output_masks = [_int_from_bits(solver, m) for m in out_masks]
    width = 4
    per_round = []
    add_by_label = {item["label"]: item for item in verif.get("additions", [])}
    for entry in entries:
        before_vals = [_int_from_bits(solver, w.mask) for w in entry["before"]]
        add_rows = []
        for rec in entry["adds"]:
            row = add_by_label.get(rec["label"])
            if row:
                add_rows.append({
                    "label": rec["label"],
                    "a_mask": row["a_mask"], "b_mask": row["b_mask"],
                    "c_mask": row["c_mask"],
                    "correlation": row["correlation"],
                    "correlation_log2": row["correlation_log2"],
                })
        per_round.append({
            "round": entry["round"],
            "state_mask": "".join(f"{m:0{width}x}" for m in before_vals),
            "adds": add_rows,
            "linear_applied": entry["linear_applied"],
        })
    per_round_log2 = round(
        sum(float(r["correlation_log2"]) for e in per_round for r in e["adds"]), 6
    )
    verification = {
        "ok": bool(verif.get("ok") and verif.get("correlation_log2") == per_round_log2),
        "correlation_log2": verif.get("correlation_log2"),
        "correlation_sign": verif.get("correlation_sign"),
        "rounds": rounds,
        "words": words,
        "additions": verif.get("additions", []),
        "wire_count": len(trail.wires),
    }
    return ArxLinearResult(
        cipher="sparx", rounds=rounds, status=status,
        correlation_log2=float(verif.get("correlation_log2") or 0.0),
        input_mask="".join(f"{m:0{width}x}" for m in input_masks),
        output_mask="".join(f"{m:0{width}x}" for m in output_masks),
        trail=per_round, seconds=time.time() - t0,
        active=len(trail.add_records),
        verified=verification["ok"],
        verification=verification,
        model_boundary=boundary,
        message="exact addition linear-correlation carry automaton; generic wire-use replay verification",
    )
