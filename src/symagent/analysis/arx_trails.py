"""Structural ARX differential trails for TEA, XTEA and HIGHT.

All three ciphers are modelled at the difference level with the exact
bit-level carry automaton for modular addition.  TEA's three constant
additions per half-round use the actual key words of a fixed reference key;
HIGHT uses the actual whitening/subkeys of a fixed reference key.  The
reduced-round boundary is the first ``rounds`` cycles/rounds; final whitening
(for HIGHT) is not included.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ortools.sat.python import cp_model

from ..ciphers import create_cipher
from .trail import BitTrail, TrailResult

MASK8 = 0xFF
MASK32 = 0xFFFFFFFF
DELTA = 0x9E3779B9


def _int_from_bits(solver: cp_model.CpSolver, bits: Sequence[Any]) -> int:
    value = 0
    for i, bit in enumerate(bits):
        if isinstance(bit, int):
            if bit & 1:
                value |= 1 << i
        elif solver.Value(bit):
            value |= 1 << i
    return value


def _fixed_bits(model: cp_model.CpModel, value: int, count: int,
                label: str) -> List[Any]:
    bits = [model.NewBoolVar(f"{label}_{i}") for i in range(count)]
    for i, bit in enumerate(bits):
        model.Add(bit == ((value >> i) & 1))
    return bits


def _xor_bits(trail: BitTrail, a: Sequence[Any], b: Sequence[Any],
              label: str) -> List[Any]:
    return [trail.xor_bit(x, y, label=f"{label}_{i}") for i, (x, y) in enumerate(zip(a, b))]


def _xor3_bits(trail: BitTrail, a: Sequence[Any], b: Sequence[Any],
               c: Sequence[Any], label: str) -> List[Any]:
    out = []
    for i, (x, y, z) in enumerate(zip(a, b, c)):
        out.append(trail.xor_bit(x, y, z, label=f"{label}_{i}"))
    return out


def _shl(bits: Sequence[Any], amount: int) -> List[Any]:
    return [bits[i - amount] if i >= amount else 0 for i in range(len(bits))]


def _shr(bits: Sequence[Any], amount: int) -> List[Any]:
    n = len(bits)
    return [bits[i + amount] if i + amount < n else 0 for i in range(n)]


def _rol(bits: Sequence[Any], amount: int) -> List[Any]:
    n = len(bits)
    return [bits[(i - amount) % n] for i in range(n)]


def _verify_add(dx: int, dy: Optional[int], dz: int, bits: int,
                constant: bool) -> Tuple[float, bool]:
    """Exact addition-differential probability via a 4-state carry DP."""
    dp: Dict[int, int] = {0: 1}
    for i in range(bits):
        ndp: Dict[int, int] = {}
        db = (dx >> i) & 1
        zb = (dz >> i) & 1
        dyb = (int(dy or 0) >> i) & 1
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


# ---------------------------------------------------------------------------
# TEA
# ---------------------------------------------------------------------------
def tea_search(cycles: int = 1, input_diff: int = 1, timeout: float = 120.0,
               workers: int = 8) -> TrailResult:
    t0 = time.time()
    cycles = max(1, min(int(cycles), 32))
    key = bytes(range(16))
    cipher = create_cipher("tea", key.hex(), variant=None)
    k = cipher.k
    trail = BitTrail("tea")
    v0 = _fixed_bits(trail.model, (int(input_diff) >> 32) & MASK32, 32, "v0")
    v1 = _fixed_bits(trail.model, int(input_diff) & MASK32, 32, "v1")
    entries: List[Dict[str, Any]] = []
    total = 0
    for cycle in range(cycles):
        total = (total + DELTA) & MASK32
        d_a = trail.add_const(_shl(v1, 4), k[0], label=f"c{cycle}_a")
        d_b = trail.add_const(v1, total, label=f"c{cycle}_b")
        d_c = trail.add_const(_shr(v1, 5), k[1], label=f"c{cycle}_c")
        d_f = _xor3_bits(trail, d_a, d_b, d_c, f"c{cycle}_f")
        v0n = trail.add(v0, d_f, label=f"c{cycle}_v0")
        d_a2 = trail.add_const(_shl(v0n, 4), k[2], label=f"c{cycle}_a2")
        d_b2 = trail.add_const(v0n, total, label=f"c{cycle}_b2")
        d_c2 = trail.add_const(_shr(v0n, 5), k[3], label=f"c{cycle}_c2")
        d_f2 = _xor3_bits(trail, d_a2, d_b2, d_c2, f"c{cycle}_f2")
        v1n = trail.add(v1, d_f2, label=f"c{cycle}_v1")
        entries.append({
            "cycle": cycle + 1,
            "v0_in": v0, "v1_in": v1,
            "a": d_a, "b": d_b, "c": d_c, "f": d_f, "v0_out": v0n,
            "a2": d_a2, "b2": d_b2, "c2": d_c2, "f2": d_f2, "v1_out": v1n,
            "sum": total,
        })
        v0, v1 = v0n, v1n
    trail.model.AddBoolOr(list(v0) + list(v1))
    status, solver = trail.solve(timeout=timeout, workers=workers)
    logp, active = trail.exact_probability_log2(solver)
    out_int = _int_from_bits(solver, v0) | (_int_from_bits(solver, v1) << 32)
    per_round = []
    verify_total = 0.0
    ok = True
    for entry in entries:
        v0_in = _int_from_bits(solver, entry["v0_in"])
        v1_in = _int_from_bits(solver, entry["v1_in"])
        v0_out = _int_from_bits(solver, entry["v0_out"])
        v1_out = _int_from_bits(solver, entry["v1_out"])
        a = _int_from_bits(solver, entry["a"])
        b = _int_from_bits(solver, entry["b"])
        c = _int_from_bits(solver, entry["c"])
        a2 = _int_from_bits(solver, entry["a2"])
        b2 = _int_from_bits(solver, entry["b2"])
        c2 = _int_from_bits(solver, entry["c2"])
        # Recompute exact probabilities with the actual key words/sum.
        p1, ok1 = _verify_add((v1_in << 4) & MASK32, k[0], a, 32, True)
        p2, ok2 = _verify_add(v1_in, entry["sum"], b, 32, True)
        p3, ok3 = _verify_add(v1_in >> 5, k[1], c, 32, True)
        p4, ok4 = _verify_add(v0_in, a ^ b ^ c, v0_out, 32, False)
        p5, ok5 = _verify_add((v0_out << 4) & MASK32, k[2], a2, 32, True)
        p6, ok6 = _verify_add(v0_out, entry["sum"], b2, 32, True)
        p7, ok7 = _verify_add(v0_out >> 5, k[3], c2, 32, True)
        p8, ok8 = _verify_add(v1_in, a2 ^ b2 ^ c2, v1_out, 32, False)
        these = [p1, p2, p3, p4, p5, p6, p7, p8]
        ok = ok and all([ok1, ok2, ok3, ok4, ok5, ok6, ok7, ok8])
        verify_total += sum(these)
        per_round.append({
            "cycle": entry["cycle"], "sum": f"{entry['sum']:08x}",
            "v0_in": f"{v0_in:08x}", "v1_in": f"{v1_in:08x}",
            "v0_out": f"{v0_out:08x}", "v1_out": f"{v1_out:08x}", "state": f"{v0_out:08x}{v1_out:08x}",
            "prob_log2": round(sum(these), 6),
        })
    verification = {
        "ok": ok,
        "probability_log2": round(verify_total, 6),
        "cycles": cycles,
    }
    return TrailResult(
        cipher="tea", rounds=cycles, kind="arx-carry-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{(int(input_diff) >> 32) & MASK32:08x}{int(input_diff) & MASK32:08x}",
        output_diff=f"{_int_from_bits(solver, v0):08x}{_int_from_bits(solver, v1):08x}",
        trail=per_round, seconds=time.time() - t0,
        verified=ok and status in ("optimal", "feasible") and abs(verify_total - logp) < 1e-6,
        verification=verification,
        model_boundary="first N cycles (2N Feistel rounds); fixed reference key; no key recovery",
        message="exact bit-level carry automaton for modular addition",
        active=active,
    )


def _rotl8(value: int, amount: int) -> int:
    amount %= 8
    return ((value << amount) | (value >> (8 - amount))) & MASK8


# ---------------------------------------------------------------------------
# XTEA
# ---------------------------------------------------------------------------
def xtea_search(cycles: int = 1, input_diff: int = 1, timeout: float = 120.0,
                workers: int = 8) -> TrailResult:
    t0 = time.time()
    cycles = max(1, min(int(cycles), 32))
    key = bytes(range(16))
    cipher = create_cipher("xtea", key.hex(), variant=None)
    k = cipher.k
    trail = BitTrail("xtea")
    v0 = _fixed_bits(trail.model, (int(input_diff) >> 32) & MASK32, 32, "v0")
    v1 = _fixed_bits(trail.model, int(input_diff) & MASK32, 32, "v1")
    entries = []
    total = 0
    for cycle in range(cycles):
        total = (total + DELTA) & MASK32
        # v0 += ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (total + k[total & 3]))
        lin = _xor_bits(trail, _shl(v1, 4), _shr(v1, 5), f"x{cycle}_lin")
        d0 = trail.add(lin, v1, label=f"x{cycle}_d0")
        v0n = trail.add(v0, d0, label=f"x{cycle}_v0")
        lin2 = _xor_bits(trail, _shl(v0n, 4), _shr(v0n, 5), f"x{cycle}_lin2")
        d1 = trail.add(lin2, v0n, label=f"x{cycle}_d1")
        v1n = trail.add(v1, d1, label=f"x{cycle}_v1")
        entries.append({
            "cycle": cycle + 1, "v0_in": v0, "v1_in": v1,
            "lin": lin, "d0": d0, "v0_out": v0n,
            "lin2": lin2, "d1": d1, "v1_out": v1n, "sum": total,
        })
        v0, v1 = v0n, v1n
    trail.model.AddBoolOr(list(v0) + list(v1))
    status, solver = trail.solve(timeout=timeout, workers=workers)
    logp, active = trail.exact_probability_log2(solver)
    per_round = []
    verify_total = 0.0
    ok = True
    for entry in entries:
        v0_in = _int_from_bits(solver, entry["v0_in"])
        v1_in = _int_from_bits(solver, entry["v1_in"])
        v0_out = _int_from_bits(solver, entry["v0_out"])
        v1_out = _int_from_bits(solver, entry["v1_out"])
        d0 = _int_from_bits(solver, entry["d0"])
        d1 = _int_from_bits(solver, entry["d1"])
        p1, ok1 = _verify_add(((v1_in << 4) & MASK32) ^ (v1_in >> 5), v1_in, d0, 32, False)
        p2, ok2 = _verify_add(v0_in, d0, v0_out, 32, False)
        p3, ok3 = _verify_add(((v0_out << 4) & MASK32) ^ (v0_out >> 5), v0_out, d1, 32, False)
        p4, ok4 = _verify_add(v1_in, d1, v1_out, 32, False)
        ok = ok and all([ok1, ok2, ok3, ok4])
        verify_total += p1 + p2 + p3 + p4
        per_round.append({
            "cycle": entry["cycle"], "sum": f"{entry['sum']:08x}",
            "v0_in": f"{v0_in:08x}", "v1_in": f"{v1_in:08x}",
            "v0_out": f"{v0_out:08x}", "v1_out": f"{v1_out:08x}", "state": f"{v0_out:08x}{v1_out:08x}",
            "prob_log2": round(p1 + p2 + p3 + p4, 6),
        })
    verification = {"ok": ok, "probability_log2": round(verify_total, 6), "cycles": cycles}
    return TrailResult(
        cipher="xtea", rounds=cycles, kind="arx-carry-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{(int(input_diff) >> 32) & MASK32:08x}{int(input_diff) & MASK32:08x}",
        output_diff=f"{_int_from_bits(solver, v0):08x}{_int_from_bits(solver, v1):08x}",
        trail=per_round, seconds=time.time() - t0,
        verified=ok and status in ("optimal", "feasible") and abs(verify_total - logp) < 1e-6,
        verification=verification,
        model_boundary="first N cycles (2N Feistel rounds); fixed reference key; no key recovery",
        message="exact bit-level carry automaton for modular addition",
        active=active,
    )


# ---------------------------------------------------------------------------
# HIGHT
# ---------------------------------------------------------------------------
def _f0(trail: BitTrail, bits: Sequence[Any], label: str) -> List[Any]:
    return [
        trail.xor_bit(a, b, c, label=f"{label}_{i}")
        for i, (a, b, c) in enumerate(zip(_rol(bits, 1), _rol(bits, 2), _rol(bits, 7)))
    ]


def _f1(trail: BitTrail, bits: Sequence[Any], label: str) -> List[Any]:
    return [
        trail.xor_bit(a, b, c, label=f"{label}_{i}")
        for i, (a, b, c) in enumerate(zip(_rol(bits, 3), _rol(bits, 4), _rol(bits, 6)))
    ]


def _byte_xor_bits(trail: BitTrail, a: Sequence[Any], b: Sequence[Any],
                   label: str) -> List[Any]:
    return [trail.xor_bit(x, y, label=f"{label}_{i}") for i, (x, y) in enumerate(zip(a, b))]


def hight_search(rounds: int = 4, input_diff: int = 1, timeout: float = 120.0,
                 workers: int = 8) -> TrailResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 31))
    key = bytes(range(16))
    cipher = create_cipher("hight", key.hex(), variant=None)
    wk, sk = cipher.whitening, cipher.subkeys
    trail = BitTrail("hight")
    # Internal byte order, LSB byte first.
    p = [
        _fixed_bits(trail.model, (int(input_diff) >> (8 * i)) & MASK8, 8, f"p{i}")
        for i in range(8)
    ]
    x = [None] * 8
    x[0] = trail.add_const(p[0], wk[0], label="wk0")
    x[1] = p[1]
    x[2] = _byte_xor_bits(trail, p[2], _fixed_bits(trail.model, wk[1], 8, "wk1"), "x2")
    x[3] = p[3]
    x[4] = trail.add_const(p[4], wk[2], label="wk2")
    x[5] = p[5]
    x[6] = _byte_xor_bits(trail, p[6], _fixed_bits(trail.model, wk[3], 8, "wk3"), "x6")
    x[7] = p[7]
    entries = []
    for r in range(rounds):
        f0_x6 = _f0(trail, x[6], f"r{r}_f0x6")
        t0v = trail.add_const(f0_x6, sk[4 * r + 3], label=f"r{r}_t0")
        x0n = _byte_xor_bits(trail, x[7], t0v, f"r{r}_x0")
        f1_x0 = _f1(trail, x[0], f"r{r}_f1x0")
        x2n = trail.add(x[1], f1_x0, label=f"r{r}_x2")
        f0_x2 = _f0(trail, x[2], f"r{r}_f0x2")
        t2v = trail.add_const(f0_x2, sk[4 * r + 1], label=f"r{r}_t2")
        x4n = _byte_xor_bits(trail, x[3], t2v, f"r{r}_x4")
        f1_x4 = _f1(trail, x[4], f"r{r}_f1x4")
        x6n = trail.add(x[5], f1_x4, label=f"r{r}_x6")
        entries.append({
            "round": r + 1,
            "in": [list(part) for part in x],
            "out": [list(x0n), list(x[0]), list(x2n), list(x[2]),
                    list(x4n), list(x[4]), list(x6n), list(x[6])],
            "t0": t0v, "t2": t2v,
        })
        x = [x0n, x[0], x2n, x[2], x4n, x[4], x6n, x[6]]
    trail.model.AddBoolOr([bit for part in x for bit in part])
    status, solver = trail.solve(timeout=timeout, workers=workers)
    logp, active = trail.exact_probability_log2(solver)
    per_round = []
    verify_total = 0.0
    ok = True
    # Initial whitening (x0 = p0 + wk0, x4 = p4 + wk2).
    p_values = [_int_from_bits(solver, part) for part in p]
    initial_x = entries[0]["in"] if entries else x
    init_x0 = _int_from_bits(solver, initial_x[0])
    init_x4 = _int_from_bits(solver, initial_x[4])
    pw1, okw1 = _verify_add(p_values[0], wk[0], init_x0, 8, True)
    pw2, okw2 = _verify_add(p_values[4], wk[2], init_x4, 8, True)
    verify_total += pw1 + pw2
    ok = ok and okw1 and okw2
    for entry in entries:
        state_in = [_int_from_bits(solver, part) for part in entry["in"]]
        state_out = [_int_from_bits(solver, part) for part in entry["out"]]
        r = entry["round"] - 1
        t0v = _int_from_bits(solver, entry["t0"])
        t2v = _int_from_bits(solver, entry["t2"])
        t1v = state_out[2]
        t3v = state_out[6]
        p1, ok1 = _verify_add(_f0_value(state_in[6]), sk[4 * r + 3], t0v, 8, True)
        p2, ok2 = _verify_add(state_in[1], _f1_value(state_in[0]), t1v, 8, False)
        p3, ok3 = _verify_add(_f0_value(state_in[2]), sk[4 * r + 1], t2v, 8, True)
        p4, ok4 = _verify_add(state_in[5], _f1_value(state_in[4]), t3v, 8, False)
        wiring = (
            (state_in[7] ^ t0v) == state_out[0]
            and (state_in[3] ^ t2v) == state_out[4]
            and state_out[1] == state_in[0]
            and state_out[3] == state_in[2]
            and state_out[5] == state_in[4]
            and state_out[7] == state_in[6]
        )
        ok = ok and all([ok1, ok2, ok3, ok4]) and wiring
        verify_total += p1 + p2 + p3 + p4
        per_round.append({
            "round": entry["round"],
            "state": "".join(f"{v:02x}" for v in state_out),
            "prob_log2": round(p1 + p2 + p3 + p4, 6),
        })
    verification = {"ok": ok, "probability_log2": round(verify_total, 6), "rounds": rounds}
    out_hex = "".join(f"{_int_from_bits(solver, part):02x}" for part in x)
    return TrailResult(
        cipher="hight", rounds=rounds, kind="arx-carry-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{int(input_diff):016x}", output_diff=out_hex,
        trail=per_round, seconds=time.time() - t0,
        verified=ok and status in ("optimal", "feasible") and abs(verify_total - logp) < 1e-6,
        verification=verification,
        model_boundary="first N of 31 regular HIGHT rounds after whitening; final round omitted; ARX addend independence",
        message="exact 8-bit carry automaton; standard ARX independence for f1(x0) addend",
        active=active,
    )


def _f0_value(value: int) -> int:
    return _rotl8(value, 1) ^ _rotl8(value, 2) ^ _rotl8(value, 7)


def _f1_value(value: int) -> int:
    return _rotl8(value, 3) ^ _rotl8(value, 4) ^ _rotl8(value, 6)



