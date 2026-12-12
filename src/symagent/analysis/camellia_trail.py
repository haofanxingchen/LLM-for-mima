"""Camellia F-function / Feistel differential trail.

Camellia's round function is eight 8-bit S-boxes followed by the byte-linear
P layer.  Round-key additions and whitening cancel in XOR differences.  The
key-dependent FL/FL^-1 layers are omitted, so the model boundary is the first
N Feistel rounds without FL insertion.  This is a structural byte-DDT
characteristic, not a full-key-schedule trail.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Sequence

from ortools.sat.python import cp_model

from .spn import build_ddt
from .trail import BitTrail, TrailResult

SBOX1 = (
    0x70, 0x82, 0x2c, 0xec, 0xb3, 0x27, 0xc0, 0xe5, 0xe4, 0x85, 0x57, 0x35,
    0xea, 0x0c, 0xae, 0x41, 0x23, 0xef, 0x6b, 0x93, 0x45, 0x19, 0xa5, 0x21,
    0xed, 0x0e, 0x4f, 0x4e, 0x1d, 0x65, 0x92, 0xbd, 0x86, 0xb8, 0xaf, 0x8f,
    0x7c, 0xeb, 0x1f, 0xce, 0x3e, 0x30, 0xdc, 0x5f, 0x5e, 0xc5, 0x0b, 0x1a,
    0xa6, 0xe1, 0x39, 0xca, 0xd5, 0x47, 0x5d, 0x3d, 0xd9, 0x01, 0x5a, 0xd6,
    0x51, 0x56, 0x6c, 0x4d, 0x8b, 0x0d, 0x9a, 0x66, 0xfb, 0xcc, 0xb0, 0x2d,
    0x74, 0x12, 0x2b, 0x20, 0xf0, 0xb1, 0x84, 0x99, 0xdf, 0x4c, 0xcb, 0xc2,
    0x34, 0x7e, 0x76, 0x05, 0x6d, 0xb7, 0xa9, 0x31, 0xd1, 0x17, 0x04, 0xd7,
    0x14, 0x58, 0x3a, 0x61, 0xde, 0x1b, 0x11, 0x1c, 0x32, 0x0f, 0x9c, 0x16,
    0x53, 0x18, 0xf2, 0x22, 0xfe, 0x44, 0xcf, 0xb2, 0xc3, 0xb5, 0x7a, 0x91,
    0x24, 0x08, 0xe8, 0xa8, 0x60, 0xfc, 0x69, 0x50, 0xaa, 0xd0, 0xa0, 0x7d,
    0xa1, 0x89, 0x62, 0x97, 0x54, 0x5b, 0x1e, 0x95, 0xe0, 0xff, 0x64, 0xd2,
    0x10, 0xc4, 0x00, 0x48, 0xa3, 0xf7, 0x75, 0xdb, 0x8a, 0x03, 0xe6, 0xda,
    0x09, 0x3f, 0xdd, 0x94, 0x87, 0x5c, 0x83, 0x02, 0xcd, 0x4a, 0x90, 0x33,
    0x73, 0x67, 0xf6, 0xf3, 0x9d, 0x7f, 0xbf, 0xe2, 0x52, 0x9b, 0xd8, 0x26,
    0xc8, 0x37, 0xc6, 0x3b, 0x81, 0x96, 0x6f, 0x4b, 0x13, 0xbe, 0x63, 0x2e,
    0xe9, 0x79, 0xa7, 0x8c, 0x9f, 0x6e, 0xbc, 0x8e, 0x29, 0xf5, 0xf9, 0xb6,
    0x2f, 0xfd, 0xb4, 0x59, 0x78, 0x98, 0x06, 0x6a, 0xe7, 0x46, 0x71, 0xba,
    0xd4, 0x25, 0xab, 0x42, 0x88, 0xa2, 0x8d, 0xfa, 0x72, 0x07, 0xb9, 0x55,
    0xf8, 0xee, 0xac, 0x0a, 0x36, 0x49, 0x2a, 0x68, 0x3c, 0x38, 0xf1, 0xa4,
    0x40, 0x28, 0xd3, 0x7b, 0xbb, 0xc9, 0x43, 0xc1, 0x15, 0xe3, 0xad, 0xf4,
    0x77, 0xc7, 0x80, 0x9e,
)


def _rol8(value: int, amount: int) -> int:
    amount %= 8
    return ((value << amount) | (value >> (8 - amount))) & 0xFF


def _ror8(value: int, amount: int) -> int:
    return _rol8(value, -amount)


SBOX2 = tuple(_rol8(value, 1) for value in SBOX1)
SBOX3 = tuple(_ror8(value, 1) for value in SBOX1)
SBOX4 = tuple(SBOX1[_rol8(value, 1)] for value in range(256))
SBOXES = (SBOX1, SBOX2, SBOX3, SBOX4, SBOX2, SBOX3, SBOX4, SBOX1)
DDTS = tuple(build_ddt(table) for table in SBOXES)


def _p_layer(t: Sequence[int]) -> List[int]:
    return [
        t[0] ^ t[2] ^ t[3] ^ t[5] ^ t[6] ^ t[7],
        t[0] ^ t[1] ^ t[3] ^ t[4] ^ t[6] ^ t[7],
        t[0] ^ t[1] ^ t[2] ^ t[4] ^ t[5] ^ t[7],
        t[1] ^ t[2] ^ t[3] ^ t[4] ^ t[5] ^ t[6],
        t[0] ^ t[1] ^ t[5] ^ t[6] ^ t[7],
        t[1] ^ t[2] ^ t[4] ^ t[6] ^ t[7],
        t[2] ^ t[3] ^ t[4] ^ t[5] ^ t[7],
        t[0] ^ t[3] ^ t[4] ^ t[5] ^ t[6],
    ]


def _int_from_bits(solver: cp_model.CpSolver, bits: Sequence[Any]) -> int:
    value = 0
    for i, bit in enumerate(bits):
        if isinstance(bit, int):
            if bit & 1:
                value |= 1 << i
        elif solver.Value(bit):
            value |= 1 << i
    return value


def _byte_xor(trail: BitTrail, *parts: Sequence[Any], label: str) -> List[Any]:
    return [
        trail.xor_bit(*[part[i] for part in parts], label=f"{label}_{i}")
        for i in range(8)
    ]


def _p_layer_bits(trail: BitTrail, t: Sequence[Sequence[Any]], label: str) -> List[List[Any]]:
    masks = [
        (0, 2, 3, 5, 6, 7), (0, 1, 3, 4, 6, 7), (0, 1, 2, 4, 5, 7),
        (1, 2, 3, 4, 5, 6), (0, 1, 5, 6, 7), (1, 2, 4, 6, 7),
        (2, 3, 4, 5, 7), (0, 3, 4, 5, 6),
    ]
    return [
        _byte_xor(trail, *[t[i] for i in mask], label=f"{label}_{j}")
        for j, mask in enumerate(masks)
    ]


def search(rounds: int = 1, input_diff: int = 1 << 64, timeout: float = 180.0,
           workers: int = 8) -> TrailResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 18))
    trail = BitTrail("camellia")
    state = [
        [trail.model.NewBoolVar(f"st{i}_{j}") for j in range(8)]
        for i in range(16)
    ]
    for i in range(16):
        for j in range(8):
            trail.model.Add(state[i][j] == ((int(input_diff) >> (8 * i + j)) & 1))
    entries: List[Dict[str, Any]] = []
    for r in range(rounds):
        before = [list(part) for part in state]
        sb_start = len(trail.sbox_records)
        t = [
            [trail.bit(f"r{r}_t{i}_{j}") for j in range(8)]
            for i in range(8)
        ]
        for i in range(8):
            trail.sbox(state[8 + i], t[i], DDTS[i], label=f"r{r}_sb{i}")
        y = _p_layer_bits(trail, t, f"r{r}_p")
        new_left = [
            _byte_xor(trail, state[i], y[i], label=f"r{r}_nl{i}")
            for i in range(8)
        ]
        if r != rounds - 1:
            state = [list(state[8 + i]) for i in range(8)] + new_left
        else:
            state = new_left + [list(state[8 + i]) for i in range(8)]
        entries.append({
            "round": r + 1,
            "in": before,
            "out": [list(part) for part in state],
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
        t_values = []
        round_logp = 0.0
        for i, record in enumerate(entry["sboxes"]):
            din = solver.Value(record["din"])
            dout = solver.Value(record["dout"])
            count = int(record["ddt"][din][dout])
            if count <= 0:
                ok = False
            else:
                round_logp -= 8 - math.log2(count)
            t_values.append(dout)
        y = _p_layer(t_values)
        new_left = [state_in[i] ^ y[i] for i in range(8)]
        if entry["round"] != rounds:
            expected = state_in[8:16] + new_left
        else:
            expected = new_left + state_in[8:16]
        ok = ok and expected == state_out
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
        cipher="camellia", rounds=rounds, kind="byte-ddt-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{int(input_diff):032x}", output_diff=out_hex,
        trail=per_round, seconds=time.time() - t0,
        verified=ok and status in ("optimal", "feasible") and abs(verify_total - logp) < 1e-6,
        verification=verification,
        model_boundary="first N Feistel rounds; FL/FL^-1 layers and whitening omitted",
        message="8-bit S-box DDTs S1-S4 + Camellia P layer; round keys cancel",
        active=active,
    )

