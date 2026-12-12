"""CLEFIA byte-oriented differential trail.

The GFN4 round applies F0/F1 to two 32-bit branches.  F0/F1 are four 8-bit
S-boxes followed by the CLEFIA M0/M1 GF(2^8) diffusion matrices.  Key
additions and the key schedule cancel in XOR differences and are omitted.
The model is a byte-level DDT characteristic over reduced rounds; it is not a
hull or a key-recovery model.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Sequence

from ortools.sat.python import cp_model

from ..ciphers.clefia import S0, S1, _mul2, _mul4, _mul6, _mul8, _mul_a
from .spn import build_ddt
from .trail import BitTrail, TrailResult

DDT0 = build_ddt(S0)
DDT1 = build_ddt(S1)


def _int_from_bits(solver: cp_model.CpSolver, bits: Sequence[Any]) -> int:
    value = 0
    for i, bit in enumerate(bits):
        if isinstance(bit, int):
            if bit & 1:
                value |= 1 << i
        elif solver.Value(bit):
            value |= 1 << i
    return value


def _byte_bits(state: Sequence[Any], index: int) -> List[Any]:
    return list(state[index])


def _mul_bits(trail: BitTrail, bits: Sequence[Any], func, label: str) -> List[Any]:
    basis = [func(1 << j) for j in range(8)]
    out = []
    for i in range(8):
        inputs = [bits[j] for j in range(8) if (basis[j] >> i) & 1]
        if not inputs:
            out.append(0)
        elif len(inputs) == 1:
            out.append(inputs[0])
        else:
            out.append(trail.xor_bit(*inputs, label=f"{label}_{i}"))
    return out


def _byte_xor(trail: BitTrail, *parts: Sequence[Any], label: str) -> List[Any]:
    out = []
    for i in range(8):
        inputs = [part[i] for part in parts]
        out.append(trail.xor_bit(*inputs, label=f"{label}_{i}"))
    return out


def _f0(trail: BitTrail, state: Sequence[Any], offset: int, label: str) -> List[Any]:
    z = [
        [trail.bit(f"{label}_s0_{i}_{j}") for j in range(8)]
        for i in range(4)
    ]
    ddt_choice = [DDT0, DDT1, DDT0, DDT1]
    for i in range(4):
        trail.sbox(
            _byte_bits(state, offset + i), z[i], ddt_choice[i],
            label=f"{label}_sb{i}",
        )
    m2 = [_mul_bits(trail, z[i], _mul2, f"{label}_m2_{i}") for i in range(4)]
    m4 = [_mul_bits(trail, z[i], _mul4, f"{label}_m4_{i}") for i in range(4)]
    m6 = [_mul_bits(trail, z[i], _mul6, f"{label}_m6_{i}") for i in range(4)]
    return [
        _byte_xor(trail, z[0], m2[1], m4[2], m6[3], label=f"{label}_y0"),
        _byte_xor(trail, m2[0], z[1], m6[2], m4[3], label=f"{label}_y1"),
        _byte_xor(trail, m4[0], m6[1], z[2], m2[3], label=f"{label}_y2"),
        _byte_xor(trail, m6[0], m4[1], m2[2], z[3], label=f"{label}_y3"),
    ]


def _f1(trail: BitTrail, state: Sequence[Any], offset: int, label: str) -> List[Any]:
    z = [
        [trail.bit(f"{label}_s1_{i}_{j}") for j in range(8)]
        for i in range(4)
    ]
    ddt_choice = [DDT1, DDT0, DDT1, DDT0]
    for i in range(4):
        trail.sbox(
            _byte_bits(state, offset + i), z[i], ddt_choice[i],
            label=f"{label}_sb{i}",
        )
    m2 = [_mul_bits(trail, z[i], _mul2, f"{label}_m2_{i}") for i in range(4)]
    m8 = [_mul_bits(trail, z[i], _mul8, f"{label}_m8_{i}") for i in range(4)]
    ma = [_mul_bits(trail, z[i], _mul_a, f"{label}_ma_{i}") for i in range(4)]
    return [
        _byte_xor(trail, z[0], m8[1], m2[2], ma[3], label=f"{label}_y0"),
        _byte_xor(trail, m8[0], z[1], ma[2], m2[3], label=f"{label}_y1"),
        _byte_xor(trail, m2[0], ma[1], z[2], m8[3], label=f"{label}_y2"),
        _byte_xor(trail, ma[0], m2[1], m8[2], z[3], label=f"{label}_y3"),
    ]


def search(rounds: int = 1, input_diff: int = 1, timeout: float = 180.0,
           workers: int = 8) -> TrailResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 18))
    trail = BitTrail("clefia")
    state = [
        [trail.model.NewBoolVar(f"st{i}_{j}") for j in range(8)]
        for i in range(16)
    ]
    for i in range(16):
        for j in range(8):
            trail.model.Add(state[i][j] == ((int(input_diff) >> (8 * i + j)) & 1))
    entries: List[Dict[str, Any]] = []
    sbox_start = 0
    for r in range(rounds):
        before = [list(part) for part in state]
        sb_start = len(trail.sbox_records)
        y0 = _f0(trail, state, 0, f"r{r}_f0")
        y1 = _f1(trail, state, 8, f"r{r}_f1")
        out = [None] * 16
        out[0:4] = [list(state[i]) for i in range(4)]
        out[4:8] = [
            _byte_xor(trail, state[4 + i], y0[i], label=f"r{r}_b1_{i}")
            for i in range(4)
        ]
        out[8:12] = [list(state[8 + i]) for i in range(4)]
        out[12:16] = [
            _byte_xor(trail, state[12 + i], y1[i], label=f"r{r}_b3_{i}")
            for i in range(4)
        ]
        if r != rounds - 1:
            state = out[4:16] + out[0:4]
        else:
            state = out
        entries.append({
            "round": r + 1,
            "in": before,
            "out": [list(part) for part in out],
            "next": [list(part) for part in state],
            "sboxes": trail.sbox_records[sb_start:],
        })
    trail.model.AddBoolOr([bit for part in state for bit in part])
    status, solver = trail.solve(timeout=timeout, workers=workers)
    logp, active = trail.exact_probability_log2(solver)
    per_round = []
    verify_total = 0.0
    ok = True
    for entry in entries:
        state_in = [_int_from_bits(solver, part) for part in entry["in"]]
        state_out = [_int_from_bits(solver, part) for part in entry["out"]]
        z = [0, 0, 0, 0]
        round_logp = 0.0
        for i, record in enumerate(entry["sboxes"][:4]):
            din = solver.Value(record["din"])
            dout = solver.Value(record["dout"])
            count = int(record["ddt"][din][dout])
            if count <= 0:
                ok = False
            round_logp -= (8 - __import__("math").log2(count)) if count else 0.0
            z[i] = dout
        # Recompute F0/F1 diffusion from the chosen S-box output bytes.
        y0 = [
            z[0] ^ _mul2(z[1]) ^ _mul4(z[2]) ^ _mul6(z[3]),
            _mul2(z[0]) ^ z[1] ^ _mul6(z[2]) ^ _mul4(z[3]),
            _mul4(z[0]) ^ _mul6(z[1]) ^ z[2] ^ _mul2(z[3]),
            _mul6(z[0]) ^ _mul4(z[1]) ^ _mul2(z[2]) ^ z[3],
        ]
        z1 = [0, 0, 0, 0]
        for i, record in enumerate(entry["sboxes"][4:]):
            din = solver.Value(record["din"])
            dout = solver.Value(record["dout"])
            count = int(record["ddt"][din][dout])
            if count <= 0:
                ok = False
            round_logp -= (8 - __import__("math").log2(count)) if count else 0.0
            z1[i] = dout
        y1 = [
            z1[0] ^ _mul8(z1[1]) ^ _mul2(z1[2]) ^ _mul_a(z1[3]),
            _mul8(z1[0]) ^ z1[1] ^ _mul_a(z1[2]) ^ _mul2(z1[3]),
            _mul2(z1[0]) ^ _mul_a(z1[1]) ^ z1[2] ^ _mul8(z1[3]),
            _mul_a(z1[0]) ^ _mul2(z1[1]) ^ _mul8(z1[2]) ^ z1[3],
        ]
        wiring = (
            state_out[0:4] == state_in[0:4]
            and state_out[4:8] == [state_in[4 + i] ^ y0[i] for i in range(4)]
            and state_out[8:12] == state_in[8:12]
            and state_out[12:16] == [state_in[12 + i] ^ y1[i] for i in range(4)]
        )
        ok = ok and wiring
        verify_total += round_logp
        per_round.append({
            "round": entry["round"],
            "state": "".join(f"{v:02x}" for v in state_out),
            "active_sboxes": sum(1 for rec in entry["sboxes"] if solver.Value(rec["din"])),
            "prob_log2": round(round_logp, 6),
        })
    verification = {"ok": ok, "probability_log2": round(verify_total, 6), "rounds": rounds}
    out_hex = "".join(f"{_int_from_bits(solver, part):02x}" for part in state)
    return TrailResult(
        cipher="clefia", rounds=rounds, kind="byte-ddt-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{int(input_diff):032x}", output_diff=out_hex,
        trail=per_round, seconds=time.time() - t0,
        verified=ok and status in ("optimal", "feasible") and abs(verify_total - logp) < 1e-6,
        verification=verification,
        model_boundary="first N GFN4 rounds; key schedule/whitening omitted (cancel in XOR differences)",
        message="8-bit S-box DDT + CLEFIA M0/M1 GF(2^8) diffusion",
        active=active,
    )


