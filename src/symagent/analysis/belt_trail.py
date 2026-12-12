"""BELT full-round differential trail (fixed key).

Bel-T's round function uses seven G functions (four byte S-boxes each) and
several 32-bit modular additions/subtractions.  G is byte-S-box followed by a
linear bit permutation; additions use the exact carry automaton and
subtractions the exact borrow automaton.  Round keys come from a fixed
reference key.  The model is a characteristic model under the standard
independent-addend assumption; it is not a key-recovery model.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Sequence

from ortools.sat.python import cp_model

from ..ciphers import create_cipher
from ..ciphers.belt import H
from .spn import build_ddt
from .trail import BitTrail, TrailResult

MASK32 = 0xFFFFFFFF
DDT_H = build_ddt(H)


def _int_from_bits(solver: cp_model.CpSolver, bits: Sequence[Any]) -> int:
    value = 0
    for i, bit in enumerate(bits):
        if isinstance(bit, int):
            if bit & 1:
                value |= 1 << i
        elif solver.Value(bit):
            value |= 1 << i
    return value


def _reverse_int(value: int) -> int:
    return int.from_bytes(value.to_bytes(4, "big")[::-1], "big")


def _rotl_int(value: int, amount: int) -> int:
    amount %= 32
    return ((value << amount) | (value >> (32 - amount))) & MASK32 if amount else value & MASK32


def _g_linear(value: int, amount: int) -> int:
    return _reverse_int(_rotl_int(_reverse_int(value), amount))


_G_PERM: Dict[int, List[int]] = {}


def _g_perm(amount: int) -> List[int]:
    if amount not in _G_PERM:
        perm = []
        for out_bit in range(32):
            for in_bit in range(32):
                if (_g_linear(1 << in_bit, amount) >> out_bit) & 1:
                    perm.append(in_bit)
                    break
            else:
                raise RuntimeError("G linear layer is not a permutation")
        _G_PERM[amount] = perm
    return _G_PERM[amount]


def _reverse_bits(bits: Sequence[Any]) -> List[Any]:
    out = [0] * 32
    for k in range(4):
        for j in range(8):
            out[8 * (3 - k) + j] = bits[8 * k + j]
    return out


def _xor_bits(trail: BitTrail, a: Sequence[Any], b: Sequence[Any], label: str) -> List[Any]:
    return [trail.xor_bit(x, y, label=f"{label}_{i}") for i, (x, y) in enumerate(zip(a, b))]


def _g_bits(trail: BitTrail, word: Sequence[Any], amount: int, label: str) -> List[Any]:
    y = [0] * 32
    for k in range(4):
        src = list(word[8 * (3 - k):8 * (3 - k) + 8])
        dst = [trail.bit(f"{label}_h{k}_{j}") for j in range(8)]
        trail.sbox(src, dst, DDT_H, label=f"{label}_h{k}")
        for j in range(8):
            y[8 * (3 - k) + j] = dst[j]
    perm = _g_perm(amount)
    return [y[perm[i]] for i in range(32)]


def search(rounds: int = 1, input_diff: int = 1, timeout: float = 240.0,
           workers: int = 8) -> TrailResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 8))
    key = bytes(range(32))
    cipher = create_cipher("belt", key.hex(), variant=None)
    k = cipher.k
    trail = BitTrail("belt")
    words = [
        [trail.model.NewBoolVar(f"w{i}_{j}") for j in range(32)]
        for i in range(4)
    ]
    for i in range(4):
        for j in range(32):
            trail.model.Add(words[i][j] == (((int(input_diff) >> (32 * i + j)) & 1)))
    entries: List[Dict[str, Any]] = []
    for r in range(rounds):
        a, b, c, d = words
        b = _xor_bits(trail, b, _g_bits(trail, trail.add_const(a, k[7 * r + 0], label=f"r{r}_a0"), 5, f"r{r}_g0"), f"r{r}_b0")
        c = _xor_bits(trail, c, _g_bits(trail, trail.add_const(d, k[7 * r + 1], label=f"r{r}_d1"), 21, f"r{r}_g1"), f"r{r}_c1")
        inner = _g_bits(trail, trail.add_const(b, k[7 * r + 2], label=f"r{r}_b2"), 13, f"r{r}_g2")
        a = _reverse_bits(trail.sub(_reverse_bits(a), _reverse_bits(inner), label=f"r{r}_sub_a"))
        e = _g_bits(trail, trail.add_const(trail.add(b, c, label=f"r{r}_bc"), k[7 * r + 3], label=f"r{r}_bc3"), 21, f"r{r}_g3")
        b = trail.add(b, e, label=f"r{r}_b_e")
        c = _reverse_bits(trail.sub(_reverse_bits(c), _reverse_bits(e), label=f"r{r}_sub_c"))
        d = trail.add(d, _g_bits(trail, trail.add_const(c, k[7 * r + 4], label=f"r{r}_c4"), 13, f"r{r}_g4"), label=f"r{r}_d_g4")
        b = _xor_bits(trail, b, _g_bits(trail, trail.add_const(a, k[7 * r + 5], label=f"r{r}_a5"), 21, f"r{r}_g5"), f"r{r}_b5")
        c = _xor_bits(trail, c, _g_bits(trail, trail.add_const(d, k[7 * r + 6], label=f"r{r}_d6"), 5, f"r{r}_g6"), f"r{r}_c6")
        a, b = b, a
        c, d = d, c
        b, c = c, b
        words = [a, b, c, d]
        entries.append({
            "round": r + 1,
            "state": [list(part) for part in words],
        })
    trail.model.AddBoolOr([bit for part in words for bit in part])
    status, solver = trail.solve(timeout=timeout, workers=workers)
    logp, active = trail.exact_probability_log2(solver)
    per_round = []
    verify_total = 0.0
    for entry in entries:
        state = [_int_from_bits(solver, part) for part in entry["state"]]
        per_round.append({
            "round": entry["round"],
            "state": "".join(f"{value:08x}" for value in state),
        })
    verification = {"ok": status in ("optimal", "feasible"), "probability_log2": round(logp, 6)}
    out_hex = "".join(f"{_int_from_bits(solver, part):08x}" for part in words)
    return TrailResult(
        cipher="belt", rounds=rounds, kind="arx-byte-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{int(input_diff):032x}", output_diff=out_hex,
        trail=per_round, seconds=time.time() - t0,
        verified=status in ("optimal", "feasible"),
        verification=verification,
        model_boundary="first N of 8 Bel-T rounds; fixed reference key; no key recovery",
        message="H S-box DDT + exact 32-bit add/sub carry/borrow automata",
        active=active,
    )
