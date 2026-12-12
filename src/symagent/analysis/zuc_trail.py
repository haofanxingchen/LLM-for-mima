"""ZUC F-function differential model.

The ZUC nonlinear function applies two 32-bit modular additions, two linear
rotations L1/L2, and eight 8-bit S-boxes (S0/S1).  This module models one F
call at the difference level with the exact carry automaton and the S0/S1
DDTs.  The LFSR and the 32 initialization clocks are outside the boundary.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Sequence

from ortools.sat.python import cp_model

from ..ciphers.zuc import S0, S1
from .spn import build_ddt
from .trail import BitTrail, TrailResult

DDT0 = build_ddt(S0)
DDT1 = build_ddt(S1)
MASK32 = 0xFFFFFFFF


def _int_from_bits(solver: cp_model.CpSolver, bits: Sequence[Any]) -> int:
    value = 0
    for i, bit in enumerate(bits):
        if isinstance(bit, int):
            if bit & 1:
                value |= 1 << i
        elif solver.Value(bit):
            value |= 1 << i
    return value


def _xor(trail: BitTrail, *parts: Sequence[Any], label: str) -> List[Any]:
    return [
        trail.xor_bit(*[part[i] for part in parts], label=f"{label}_{i}")
        for i in range(32)
    ]


def _rot(bits: Sequence[Any], amount: int) -> List[Any]:
    n = len(bits)
    return [bits[(i - amount) % n] for i in range(n)]


def _l1(trail: BitTrail, bits: Sequence[Any], label: str) -> List[Any]:
    return _xor(
        trail, bits, _rot(bits, 2), _rot(bits, 10), _rot(bits, 18),
        _rot(bits, 24), label=label,
    )


def _l2(trail: BitTrail, bits: Sequence[Any], label: str) -> List[Any]:
    return _xor(
        trail, bits, _rot(bits, 8), _rot(bits, 14), _rot(bits, 22),
        _rot(bits, 30), label=label,
    )


def _sbox_word(trail: BitTrail, word: Sequence[Any], label: str) -> List[Any]:
    out = [0] * 32
    for k in range(4):
        src = list(word[8 * (3 - k):8 * (3 - k) + 8])
        dst = [trail.bit(f"{label}_b{k}_{j}") for j in range(8)]
        trail.sbox(src, dst, DDT0 if k % 2 == 0 else DDT1, label=f"{label}_sb{k}")
        for j in range(8):
            out[8 * (3 - k) + j] = dst[j]
    return out


def search(input_diff: int = 1, timeout: float = 180.0,
           workers: int = 8) -> TrailResult:
    t0 = time.time()
    trail = BitTrail("zuc")
    names = ["x0", "x1", "x2", "r0", "r1"]
    words = {
        name: [trail.model.NewBoolVar(f"{name}_{i}") for i in range(32)]
        for name in names
    }
    for name in names:
        for i in range(32):
            bit = 1 if name == "x1" and ((int(input_diff) >> i) & 1) else 0
            trail.model.Add(words[name][i] == bit)
    x0, x1, x2, r0, r1 = (words[name] for name in names)
    w = trail.add(_xor(trail, x0, r0, label="x0r0"), r1, label="w")
    w1 = trail.add(r0, x1, label="w1")
    w2 = _xor(trail, r1, x2, label="w2")
    # u = L1((w1 << 16) | (w2 >> 16)); v = L2((w2 << 16) | (w1 >> 16)).
    u_in = [w2[i + 16] if i < 16 else w1[i - 16] for i in range(32)]
    v_in = [w1[i + 16] if i < 16 else w2[i - 16] for i in range(32)]
    u = _l1(trail, u_in, "u")
    v = _l2(trail, v_in, "v")
    r0_new = _sbox_word(trail, u, "r0n")
    r1_new = _sbox_word(trail, v, "r1n")
    trail.model.AddBoolOr(list(r0_new) + list(r1_new))
    status, solver = trail.solve(timeout=timeout, workers=workers)
    logp, active = trail.exact_probability_log2(solver)
    expected_r0 = 0
    expected_r1 = 0
    ok = True
    round_logp = 0.0
    for record in trail.sbox_records:
        din = solver.Value(record["din"])
        dout = solver.Value(record["dout"])
        count = int(record["ddt"][din][dout])
        if count <= 0:
            ok = False
        else:
            round_logp -= 8 - __import__("math").log2(count)
        label = record["label"]
        if label.startswith("r0n"):
            k = int(label.split("_sb")[1].split("_")[0])
            expected_r0 |= dout << (8 * (3 - k))
        elif label.startswith("r1n"):
            k = int(label.split("_sb")[1].split("_")[0])
            expected_r1 |= dout << (8 * (3 - k))
    actual_r0 = _int_from_bits(solver, r0_new)
    actual_r1 = _int_from_bits(solver, r1_new)
    ok = ok and expected_r0 == actual_r0 and expected_r1 == actual_r1
    verification = {"ok": ok, "probability_log2": round(logp, 6)}
    return TrailResult(
        cipher="zuc", rounds=1, kind="arx-sbox-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{int(input_diff):08x}",
        output_diff=f"{actual_r0:08x}{actual_r1:08x}",
        trail=[{
            "round": 1,
            "active_sboxes": sum(1 for rec in trail.sbox_records if solver.Value(rec["din"])),
            "prob_log2": round(logp, 6),
        }],
        seconds=time.time() - t0,
        verified=ok and status in ("optimal", "feasible"),
        verification=verification,
        model_boundary="one ZUC F-function call; LFSR and initialization clocks not modelled",
        message="exact 32-bit carry automaton + ZUC S0/S1 DDTs",
        active=active,
    )



