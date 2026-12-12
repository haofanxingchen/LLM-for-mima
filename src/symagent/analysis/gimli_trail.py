"""Gimli permutation differential trail.

Gimli's SP-box is a bitwise 3-word map containing two ANDs and one OR per
column.  XOR/rotation/shift are linear; iota and word swaps are linear or
constants, so a differential trail is modelled by counting active AND/OR
gates.  Each active gate contributes exactly one bit of probability
(``2**-1``), which is the standard Boolean differential weight.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Sequence

from ortools.sat.python import cp_model

from .trail import BitTrail, TrailResult

MASK32 = 0xFFFFFFFF
BITS = 384
WORDS = 12


def _int_from_bits(solver: cp_model.CpSolver, bits: Sequence[Any]) -> int:
    value = 0
    for i, bit in enumerate(bits):
        if isinstance(bit, int):
            if bit & 1:
                value |= 1 << i
        elif solver.Value(bit):
            value |= 1 << i
    return value


def _rol(bits: Sequence[Any], amount: int) -> List[Any]:
    n = len(bits)
    return [bits[(i - amount) % n] for i in range(n)]


def _shl(bits: Sequence[Any], amount: int) -> List[Any]:
    return [bits[i - amount] if i >= amount else 0 for i in range(len(bits))]


def _xor3(trail: BitTrail, a: Sequence[Any], b: Sequence[Any],
          c: Sequence[Any], label: str) -> List[Any]:
    return [
        trail.xor_bit(x, y, z, label=f"{label}_{i}")
        for i, (x, y, z) in enumerate(zip(a, b, c))
    ]


def search(rounds: int = 2, input_diff: int = 1, timeout: float = 120.0,
           workers: int = 8) -> TrailResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 24))
    trail = BitTrail("gimli")
    words = [
        [
            trail.model.NewBoolVar(f"w{i}_{j}")
            for j in range(32)
        ]
        for i in range(WORDS)
    ]
    for i in range(WORDS):
        for j in range(32):
            trail.model.Add(words[i][j] == (((int(input_diff) >> (32 * i + j)) & 1)))
    entries: List[Dict[str, Any]] = []
    gate_start = 0
    for step in range(rounds):
        round_no = 24 - step
        before = [list(word) for word in words]
        gate_records_before = len(trail.gate_records)
        for column in range(4):
            x = _rol(words[column], 24)
            y = _rol(words[4 + column], 9)
            z = words[8 + column]
            yz = [
                trail.and_gate(trail.bit(f"r{step}_yz_{column}_{j}"), y[j], z[j])
                for j in range(32)
            ]
            xz = [
                trail.or_gate(trail.bit(f"r{step}_xz_{column}_{j}"), x[j], z[j])
                for j in range(32)
            ]
            xy = [
                trail.and_gate(trail.bit(f"r{step}_xy_{column}_{j}"), x[j], y[j])
                for j in range(32)
            ]
            new_z = _xor3(trail, x, _shl(z, 1), _shl(yz, 2), f"r{step}_nz{column}")
            new_y = _xor3(trail, y, x, _shl(xz, 1), f"r{step}_ny{column}")
            new_x = _xor3(trail, z, y, _shl(xy, 3), f"r{step}_nx{column}")
            words[8 + column] = new_z
            words[4 + column] = new_y
            words[column] = new_x
        if round_no % 4 == 0:
            words[0], words[1] = words[1], words[0]
            words[2], words[3] = words[3], words[2]
        elif round_no % 4 == 2:
            words[0], words[2] = words[2], words[0]
            words[1], words[3] = words[3], words[1]
        entries.append({
            "round": step + 1,
            "round_no": round_no,
            "in": before,
            "out": [list(word) for word in words],
            "gates": trail.gate_records[gate_records_before:],
        })
    trail.model.AddBoolOr([bit for word in words for bit in word])
    status, solver = trail.solve(timeout=timeout, workers=workers)
    logp, active = trail.exact_probability_log2(solver)
    per_round = []
    verify_total = 0.0
    ok = True
    for entry in entries:
        gate_weight = 0
        for gate in entry["gates"]:
            a = solver.Value(gate["a"]) if not isinstance(gate["a"], int) else gate["a"] & 1
            b = solver.Value(gate["b"]) if not isinstance(gate["b"], int) else gate["b"] & 1
            out = solver.Value(gate["out"]) if not isinstance(gate["out"], int) else gate["out"] & 1
            act = solver.Value(gate["active"])
            expected_active = 1 if (a or b) else 0
            if act != expected_active:
                ok = False
            if act:
                gate_weight += 1
        verify_total -= gate_weight
        state = "".join(
            f"{_int_from_bits(solver, word):08x}" for word in entry["out"]
        )
        per_round.append({
            "round": entry["round"],
            "round_no": entry["round_no"],
            "state": state,
            "active_gates": gate_weight,
            "prob_log2": -gate_weight,
        })
    verification = {
        "ok": ok,
        "probability_log2": round(verify_total, 6),
        "rounds": rounds,
        "active_gates": active,
    }
    out_hex = "".join(f"{_int_from_bits(solver, word):08x}" for word in words)
    return TrailResult(
        cipher="gimli", rounds=rounds, kind="boolean-gate-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{int(input_diff):096x}", output_diff=out_hex,
        trail=per_round, seconds=time.time() - t0,
        verified=ok and status in ("optimal", "feasible") and abs(verify_total - logp) < 1e-6,
        verification=verification,
        model_boundary="first N of 24 Gimli rounds; SP-box gate-level differential; constants omitted",
        message="AND/OR differential weight; XOR/rotations/shifts are linear",
        active=active,
    )

