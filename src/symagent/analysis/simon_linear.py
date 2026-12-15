"""SIMON linear characteristic search via OR-Tools CP-SAT.

The round function is

    x' = y ^ (ROL1(x) & ROL8(x)) ^ ROL2(x) ^ k
    y' = x

The only nonlinear operation is the bitwise AND.  For one AND gate with
output linear mask bit c:

* c = 0 forces both input mask bits a = b = 0 (correlation 1);
* c = 1 makes the gate active, allows a,b in {0,1}, contributes magnitude
  1/2 (weight 1) and sign -1 exactly when a = b = 1.

The CP-SAT model searches for the minimum active-AND weight trail.  The
verifier replays every wire's mask parity and every AND-gate approximation
independently from the extracted masks.  This is a characteristic model (not
a complete linear hull, and not a key-recovery attack); the structural sign
ignores the unknown round-key parity.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List

from .arx_linear import ArxLinearResult, LinearTrail, _int_from_bits

SIMON_TOTAL_ROUNDS = {16: 32, 24: 36, 32: 44, 48: 54, 64: 72}
SIMON_VARIANTS = {
    16: "SIMON32/64",
    24: "SIMON48/96",
    32: "SIMON64/128",
    48: "SIMON96/144",
    64: "SIMON128/256",
}


def simon_search(rounds: int = 6, word_bits: int = 16, timeout: float = 120.0,
                 workers: int = 8) -> ArxLinearResult:
    t0 = time.time()
    word_bits = int(word_bits)
    if word_bits not in SIMON_TOTAL_ROUNDS:
        raise ValueError("SIMON linear model supports word_bits in {16,24,32,48,64}")
    max_rounds = SIMON_TOTAL_ROUNDS[word_bits]
    rounds = max(1, min(int(rounds), max_rounds))
    variant = SIMON_VARIANTS[word_bits]
    trail = LinearTrail(word_bits)
    x = trail.new_input("x")
    y = trail.new_input("y")
    inputs = [x, y]
    entries: List[Dict[str, Any]] = []
    for r in range(rounds):
        x_before, y_before = x, y
        x_rot1 = trail.rot(x, 1, f"r{r}_xrol1", "rol")
        x_rot8 = trail.rot(x, 8, f"r{r}_xrol8", "rol")
        gate = trail.and_linear(x_rot1, x_rot8, f"r{r}_and")
        x_rot2 = trail.rot(x, 2, f"r{r}_xrol2", "rol")
        mix = trail.xor(y, x_rot2, f"r{r}_mix")
        x_new = trail.xor(mix, gate, f"r{r}_xnew")
        entries.append({
            "round": r + 1, "x_before": x_before, "y_before": y_before,
            "x_new": x_new, "gate": gate,
            "add_record": trail.and_records[-1],
        })
        x, y = x_new, x_before
    out_x = trail.terminal(x, "out_x")
    out_y = trail.terminal(y, "out_y")
    trail.finalize(inputs, [out_x, out_y])
    status, solver = trail.solve(timeout=timeout, workers=workers)
    boundary = (
        f"first N of {max_rounds} {variant} rounds (word_bits={word_bits}); "
        "characteristic linear trail; active-AND weight; structural sign ignores round-key parity"
    )
    if status not in ("optimal", "feasible"):
        return ArxLinearResult(
            cipher="simon", rounds=rounds, status=status,
            correlation_log2=0.0, input_mask="", output_mask="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status},
            model_boundary=boundary, message="no linear trail found",
        )
    verif = trail.verify_extracted(solver)
    width = (word_bits + 3) // 4
    input_masks = [_int_from_bits(solver, w.mask) for w in inputs]
    output_masks = [_int_from_bits(solver, m) for m in (out_x, out_y)]
    gate_by_label = {g["label"]: g for g in verif.get("and_gates", [])}
    per_round = []
    total_active = 0
    for entry in entries:
        x_in = _int_from_bits(solver, entry["x_before"].mask)
        y_in = _int_from_bits(solver, entry["y_before"].mask)
        x_out = _int_from_bits(solver, entry["x_new"].mask)
        rec = entry["add_record"]
        g = gate_by_label.get(rec["label"], {})
        active = int(g.get("active", 0))
        total_active += active
        a_val = _int_from_bits(solver, rec["a"])
        b_val = _int_from_bits(solver, rec["b"])
        c_val = _int_from_bits(solver, rec["c"])
        per_round.append({
            "round": entry["round"],
            "x_mask": f"{x_in:0{width}x}",
            "y_mask": f"{y_in:0{width}x}",
            "x_out_mask": f"{x_out:0{width}x}",
            "y_out_mask": f"{x_in:0{width}x}",
            "and_a_mask": f"{a_val:0{width}x}",
            "and_b_mask": f"{b_val:0{width}x}",
            "and_c_mask": f"{c_val:0{width}x}",
            "active_and": active,
            "weight": active,
            "sign": int(g.get("sign", 1)),
            "probability_log2": -float(active),
        })
    per_round_log2 = round(-float(sum(e["active_and"] for e in per_round)), 6)
    verification = {
        "ok": bool(verif.get("ok") and verif.get("correlation_log2") == per_round_log2
                   and int(verif.get("correlation_log2")) == -total_active),
        "correlation_log2": verif.get("correlation_log2"),
        "probability_log2": -float(total_active),
        "correlation_sign": verif.get("correlation_sign"),
        "active_and": total_active,
        "active_sboxes": total_active,
        "rounds": rounds,
        "word_bits": word_bits,
        "and_gates": verif.get("and_gates", []),
        "wire_count": len(trail.wires),
        "note": "structural sign ignores round-key parity; characteristic trail, not linear hull",
    }
    return ArxLinearResult(
        cipher="simon", rounds=rounds, status=status,
        correlation_log2=float(verif.get("correlation_log2") or 0.0),
        input_mask="".join(f"{m:0{width}x}" for m in input_masks),
        output_mask="".join(f"{m:0{width}x}" for m in output_masks),
        trail=per_round, seconds=time.time() - t0,
        active=total_active,
        verified=verification["ok"],
        verification=verification,
        model_boundary=boundary,
        message="active-AND linear trail; generic wire-use parity replay verification",
    )
