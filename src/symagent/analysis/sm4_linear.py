"""SM4 linear characteristic search via OR-Tools CP-SAT.

The SM4 round function is

    u  = x1 ^ x2 ^ x3
    y  = SBOX(u)                       # four parallel 8-bit S-boxes
    v  = y ^ ROL2(y) ^ ROL10(y) ^ ROL18(y) ^ ROL24(y)
    x4 = x0 ^ v

The model uses the exact 8-bit linear approximation table (LAT) of the SM4
S-box for each byte, and word-level linear-mask wires for the XOR/rotation
layer.  The objective minimizes the sum of ``-log2(|LAT|/256)`` weights;
the correlation (including sign) is recomputed from the selected transitions
and all mask wires are replayed independently.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Tuple

from ortools.sat.python import cp_model

from ..ciphers.sm4_sbox import SBOX
from .arx_linear import ArxLinearResult, LinearTrail, _int_from_bits

MASK32 = 0xFFFFFFFF
WORD_BITS = 32
SBOX_BITS = 8


def _parity(value: int) -> int:
    value ^= value >> 4
    value ^= value >> 2
    value ^= value >> 1
    return value & 1


def _build_lat() -> List[List[int]]:
    lat = [[0] * 256 for _ in range(256)]
    for b in range(256):
        vec = [-1 if (SBOX[x] & b).bit_count() & 1 else 1 for x in range(256)]
        h = 1
        while h < 256:
            for i in range(0, 256, h * 2):
                for j in range(i, i + h):
                    u = vec[j]
                    v = vec[j + h]
                    vec[j] = u + v
                    vec[j + h] = u - v
            h *= 2
        for a in range(256):
            lat[a][b] = vec[a]
    return lat


LAT = _build_lat()


def _build_lat_tuples() -> List[Tuple[int, int, int]]:
    rows: List[Tuple[int, int, int]] = []
    for a in range(256):
        row = LAT[a]
        for b, value in enumerate(row):
            if value:
                cost = int(round(-math.log2(abs(value) / 256.0) * 1000))
                rows.append((a, b, cost))
    return rows


LAT_TUPLES = _build_lat_tuples()


def _xor_linear_layer(trail: LinearTrail, y, r: int):
    """v = y ^ ROL2(y) ^ ROL10(y) ^ ROL18(y) ^ ROL24(y)."""
    y2 = trail.rot(y, 2, f"r{r}_rol2", "rol")
    y10 = trail.rot(y, 10, f"r{r}_rol10", "rol")
    y18 = trail.rot(y, 18, f"r{r}_rol18", "rol")
    y24 = trail.rot(y, 24, f"r{r}_rol24", "rol")
    acc = trail.xor(y, y2, f"r{r}_lx1")
    acc = trail.xor(acc, y10, f"r{r}_lx2")
    acc = trail.xor(acc, y18, f"r{r}_lx3")
    return trail.xor(acc, y24, f"r{r}_lv")


def sm4_search(rounds: int = 2, timeout: float = 120.0,
               workers: int = 8) -> ArxLinearResult:
    t0 = time.time()
    max_rounds = 32
    rounds = max(1, min(int(rounds), max_rounds))
    trail = LinearTrail(32)
    state = [trail.new_input(f"x{i}") for i in range(4)]
    inputs = list(state)
    entries: List[Dict[str, Any]] = []
    for r in range(rounds):
        before = list(state)
        u = trail.xor(state[1], state[2], f"r{r}_u12")
        u = trail.xor(u, state[3], f"r{r}_u123")
        # S-box input mask byte vars are appended as a single use on the u wire.
        use_bits = trail._mask(f"r{r}_sbox_in")
        u.uses.append(use_bits)
        y = trail._wire(f"r{r}_sbox_out", "sbox")
        records = []
        for j in range(4):
            a_bits = use_bits[8 * j:8 * j + 8]
            b_bits = y.mask[8 * j:8 * j + 8]
            din = sum(a_bits[k] * (1 << k) for k in range(8))
            dout = sum(b_bits[k] * (1 << k) for k in range(8))
            cost = trail.model.NewIntVar(0, 8000, f"r{r}_s{j}_cost")
            trail.model.AddAllowedAssignments([din, dout, cost], LAT_TUPLES)
            trail.terms.append(cost)
            records.append({
                "label": f"r{r}_s{j}", "byte": j, "a_bits": a_bits, "b_bits": b_bits,
            })
        trail.events.append({
            "op": "sbox", "input": u.id, "output": y.id,
            "byte_bits": 8, "lat": LAT, "records": records,
        })
        v = _xor_linear_layer(trail, y, r)
        x4 = trail.xor(state[0], v, f"r{r}_x4")
        entries.append({
            "round": r + 1, "before": before, "u": u, "y": y, "v": v, "x4": x4,
            "records": records,
        })
        state = [state[1], state[2], state[3], x4]
    out_masks = [trail.terminal(wire, f"out{i}") for i, wire in enumerate(state)]
    trail.finalize(inputs, out_masks)
    status, solver = trail.solve(timeout=timeout, workers=workers)
    boundary = (
        f"first N of {max_rounds} SM4 rounds; characteristic linear trail "
        "(8-bit S-box LAT + 32-bit linear layer; round keys ignored in masks)"
    )
    if status not in ("optimal", "feasible"):
        return ArxLinearResult(
            cipher="sm4", rounds=rounds, status=status,
            correlation_log2=0.0, input_mask="", output_mask="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status},
            model_boundary=boundary, message="no linear trail found",
        )
    verif = trail.verify_extracted(solver)
    input_masks = [_int_from_bits(solver, w.mask) for w in inputs]
    output_masks = [_int_from_bits(solver, m) for m in out_masks]
    sbox_details = verif.get("sboxes", [])
    details_by_label = {row["label"]: row for row in sbox_details}
    per_round = []
    active_sboxes = 0
    for entry in entries:
        before_vals = [_int_from_bits(solver, w.mask) for w in entry["before"]]
        u_val = _int_from_bits(solver, entry["u"].mask)
        y_val = _int_from_bits(solver, entry["y"].mask)
        x4_val = _int_from_bits(solver, entry["x4"].mask)
        bytes_rows = []
        round_log2 = 0.0
        active_round = 0
        for rec in entry["records"]:
            row = details_by_label.get(rec["label"])
            if row is None:
                continue
            if row["din"]:
                active_round += 1
            val = row["lat"]
            if val:
                round_log2 += math.log2(abs(val) / 256.0)
            bytes_rows.append({
                "index": row["byte"],
                "din": row["din"],
                "dout": row["dout"],
                "lat": val,
                "correlation_log2": row["correlation_log2"],
            })
        active_sboxes += active_round
        per_round.append({
            "round": entry["round"],
            "state_mask": "".join(f"{m:08x}" for m in before_vals),
            "sbox_input": f"{u_val:08x}",
            "after_sbox": f"{y_val:08x}",
            "x4_mask": f"{x4_val:08x}",
            "active_sboxes": active_round,
            "sboxes": bytes_rows,
            "correlation_log2": round(round_log2, 6),
        })
    per_round_log2 = round(
        sum(float(e["correlation_log2"]) for e in per_round), 6
    )
    verification = {
        "ok": bool(verif.get("ok") and verif.get("correlation_log2") == per_round_log2),
        "correlation_log2": verif.get("correlation_log2"),
        "probability_log2": verif.get("correlation_log2"),
        "correlation_sign": verif.get("correlation_sign"),
        "active_sboxes": active_sboxes,
        "rounds": rounds,
        "sboxes": sbox_details,
        "wire_count": len(trail.wires),
        "note": "characteristic linear trail; S-box LAT sign included; not a linear hull",
    }
    return ArxLinearResult(
        cipher="sm4", rounds=rounds, status=status,
        correlation_log2=float(verif.get("correlation_log2") or 0.0),
        input_mask="".join(f"{m:08x}" for m in input_masks),
        output_mask="".join(f"{m:08x}" for m in output_masks),
        trail=per_round, seconds=time.time() - t0,
        active=active_sboxes,
        verified=verification["ok"],
        verification=verification,
        model_boundary=boundary,
        message="exact SM4 S-box LAT + linear-layer mask trail; generic wire-use replay verification",
    )
