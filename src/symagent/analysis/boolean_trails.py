"""Boolean differential trails for Grain-128 and Trivium.

Both ciphers are represented as bit-level Boolean circuits.  XOR is linear,
AND gates use the exact Boolean differential transition (weight 1 whenever an
input difference is active), and the output/keystream difference is forced at
the final modelled clock.  The model covers the first ``rounds``
initialization clocks (Grain-128: 256 clocks total; Trivium: 1152 clocks).
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Sequence

from ortools.sat.python import cp_model

from .trail import BitTrail, TrailResult


def _xor(trail: BitTrail, *bits: Any, label: str = "") -> Any:
    return trail.xor_bit(*bits, label=label)


def _xor_list(trail: BitTrail, bits: Sequence[Any], label: str) -> Any:
    return tree_xor(trail, list(bits), label)


def tree_xor(trail: BitTrail, bits: List[Any], label: str) -> Any:
    if not bits:
        return 0
    layer = list(bits)
    level = 0
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            if i + 1 < len(layer):
                nxt.append(_xor(trail, layer[i], layer[i + 1], label=f"{label}_{level}_{i}"))
            else:
                nxt.append(layer[i])
        layer = nxt
        level += 1
    return layer[0]


def _and(trail: BitTrail, a: Any, b: Any, label: str) -> Any:
    return trail.and_gate(trail.bit(f"{label}_and"), a, b)


def _and3(trail: BitTrail, a: Any, b: Any, c: Any, label: str) -> Any:
    return trail.and3_gate(trail.bit(f"{label}_and3"), a, b, c)


def _int_from_bits(solver: cp_model.CpSolver, bits: Sequence[Any]) -> int:
    value = 0
    for i, bit in enumerate(bits):
        if isinstance(bit, int):
            if bit & 1:
                value |= 1 << i
        elif solver.Value(bit):
            value |= 1 << i
    return value


def grain_search(rounds: int = 16, input_diff: int | None = None, timeout: float = 120.0,
                 workers: int = 8, cipher_name: str = "grain-128") -> TrailResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 256))
    if input_diff is None:
        if rounds <= 1:
            input_diff = 1 << 8
        elif rounds <= 8:
            input_diff = 1 << 15
        elif rounds < 32:
            input_diff = 1 << 23
        else:
            input_diff = 1 << 39
    trail = BitTrail(cipher_name)
    lfsr = [trail.model.NewBoolVar(f"l{i}") for i in range(128)]
    nfsr = [trail.model.NewBoolVar(f"n{i}") for i in range(128)]
    for i in range(96):
        trail.model.Add(lfsr[i] == ((int(input_diff) >> i) & 1))
    for i in range(96, 128):
        trail.model.Add(lfsr[i] == 0)
    for i in range(128):
        trail.model.Add(nfsr[i] == 0)
    entries: List[Dict[str, Any]] = []
    z_final = None
    for r in range(rounds):
        gate_start = len(trail.gate_records)
        h = _xor(
            trail,
            _and(trail, nfsr[12], lfsr[8], f"r{r}_h0"),
            _and(trail, lfsr[13], lfsr[20], f"r{r}_h1"),
            _and(trail, nfsr[95], lfsr[42], f"r{r}_h2"),
            _and(trail, lfsr[60], lfsr[79], f"r{r}_h3"),
            _and3(trail, nfsr[12], nfsr[95], lfsr[95], f"r{r}_h4"),
            label=f"r{r}_hxor",
        )
        z = _xor(
            trail, h, lfsr[93], nfsr[2], nfsr[15], nfsr[36], nfsr[45],
            nfsr[64], nfsr[73], nfsr[89], label=f"r{r}_z",
        )
        lfsr_fb = _xor(
            trail, lfsr[96], lfsr[81], lfsr[70], lfsr[38], lfsr[7], lfsr[0],
            label=f"r{r}_lfb",
        )
        nfsr_fb = _xor(
            trail, lfsr[0], nfsr[96], nfsr[91], nfsr[56], nfsr[26], nfsr[0],
            _and(trail, nfsr[84], nfsr[68], f"r{r}_n0"),
            _and(trail, nfsr[67], nfsr[3], f"r{r}_n1"),
            _and(trail, nfsr[65], nfsr[61], f"r{r}_n2"),
            _and(trail, nfsr[59], nfsr[27], f"r{r}_n3"),
            _and(trail, nfsr[48], nfsr[40], f"r{r}_n4"),
            _and(trail, nfsr[18], nfsr[17], f"r{r}_n5"),
            _and(trail, nfsr[13], nfsr[11], f"r{r}_n6"),
            label=f"r{r}_nfb",
        )
        lfsr = lfsr[1:] + [lfsr_fb]
        nfsr = nfsr[1:] + [nfsr_fb]
        # Grain initialization feeds z back into both shift registers.
        lfsr[-1] = _xor(trail, lfsr[-1], z, label=f"r{r}_lz")
        nfsr[-1] = _xor(trail, nfsr[-1], z, label=f"r{r}_nz")
        entries.append({
            "round": r + 1,
            "gates": trail.gate_records[gate_start:],
            "z": z,
        })
        z_final = z
    trail.model.Add(z_final == 1)
    status, solver = trail.solve(timeout=timeout, workers=workers)
    if status not in ("optimal", "feasible"):
        return TrailResult(
            cipher=cipher_name, rounds=rounds, kind="boolean-gate-characteristic",
            status=status, probability_log2=0.0,
            input_diff=f"{int(input_diff):024x}", output_diff="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status, "rounds": rounds},
            model_boundary=f"first {rounds} initialization clocks; key fixed 0",
            message="no differential characteristic found for this input difference/rounds",
        )
    logp, active = trail.exact_probability_log2(solver)
    per_round = []
    verify_total = 0.0
    ok = True
    for entry in entries:
        active_gates = 0
        for gate in entry["gates"]:
            a = solver.Value(gate["a"]) if not isinstance(gate["a"], int) else gate["a"] & 1
            b = solver.Value(gate["b"]) if not isinstance(gate["b"], int) else gate["b"] & 1
            act = solver.Value(gate["active"])
            if act != (1 if (a or b) else 0):
                ok = False
            active_gates += int(act)
        verify_total -= active_gates
        per_round.append({
            "round": entry["round"],
            "keystream_diff": solver.Value(entry["z"]),
            "active_gates": active_gates,
            "prob_log2": -active_gates,
        })
    verification = {
        "ok": ok and solver.Value(z_final) == 1,
        "probability_log2": round(verify_total, 6),
        "rounds": rounds,
    }
    return TrailResult(
        cipher=cipher_name, rounds=rounds, kind="boolean-gate-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{int(input_diff):024x}",
        output_diff="1" if solver.Value(z_final) else "0",
        trail=per_round, seconds=time.time() - t0,
        verified=verification["ok"] and abs(verify_total - logp) < 1e-6,
        verification=verification,
        model_boundary=f"first {rounds} initialization clocks (Grain-128 has 256); key fixed 0; AEAD framing not modelled",
        message="Boolean AND-gate differential weight; XOR is linear; 3-input AND decomposed into two binary gates",
        active=active,
    )


def trivium_search(rounds: int = 70, input_diff: int | None = None, timeout: float = 120.0,
                   workers: int = 8) -> TrailResult:
    t0 = time.time()
    rounds = max(1, min(int(rounds), 1152))
    if input_diff is None:
        input_diff = 1 << 68 if rounds < 64 else 1 << 79
    trail = BitTrail("trivium")
    state = [trail.model.NewBoolVar(f"s{i}") for i in range(288)]
    for i in range(288):
        value = ((int(input_diff) >> (i - 93)) & 1) if 93 <= i < 173 else 0
        trail.model.Add(state[i] == value)
    entries: List[Dict[str, Any]] = []
    out_final = None
    for r in range(rounds):
        gate_start = len(trail.gate_records)
        t1 = _xor(trail, state[65], state[92], label=f"r{r}_t1")
        t2 = _xor(trail, state[161], state[176], label=f"r{r}_t2")
        t3 = _xor(trail, state[242], state[287], label=f"r{r}_t3")
        out = _xor(trail, t1, t2, t3, label=f"r{r}_z")
        t1n = _xor(trail, t1, _and(trail, state[90], state[91], f"r{r}_a1"), state[170], label=f"r{r}_t1n")
        t2n = _xor(trail, t2, _and(trail, state[174], state[175], f"r{r}_a2"), state[263], label=f"r{r}_t2n")
        t3n = _xor(trail, t3, _and(trail, state[285], state[286], f"r{r}_a3"), state[68], label=f"r{r}_t3n")
        state = [t3n] + state[0:92] + [t1n] + state[93:176] + [t2n] + state[177:287]
        entries.append({"round": r + 1, "gates": trail.gate_records[gate_start:], "z": out})
        out_final = out
    trail.model.Add(out_final == 1)
    status, solver = trail.solve(timeout=timeout, workers=workers)
    if status not in ("optimal", "feasible"):
        return TrailResult(
            cipher="trivium", rounds=rounds, kind="boolean-gate-characteristic",
            status=status, probability_log2=0.0,
            input_diff=f"{int(input_diff):020x}", output_diff="",
            trail=[], seconds=time.time() - t0, verified=False,
            verification={"ok": False, "reason": status, "rounds": rounds},
            model_boundary=f"first {rounds} of 1152 Trivium initialization clocks; key fixed 0",
            message="no differential characteristic found for this input difference/rounds",
        )
    logp, active = trail.exact_probability_log2(solver)
    per_round = []
    verify_total = 0.0
    ok = True
    for entry in entries:
        active_gates = 0
        for gate in entry["gates"]:
            a = solver.Value(gate["a"]) if not isinstance(gate["a"], int) else gate["a"] & 1
            b = solver.Value(gate["b"]) if not isinstance(gate["b"], int) else gate["b"] & 1
            act = solver.Value(gate["active"])
            if act != (1 if (a or b) else 0):
                ok = False
            active_gates += int(act)
        verify_total -= active_gates
        per_round.append({
            "round": entry["round"],
            "keystream_diff": solver.Value(entry["z"]),
            "active_gates": active_gates,
            "prob_log2": -active_gates,
        })
    verification = {
        "ok": ok and solver.Value(out_final) == 1,
        "probability_log2": round(verify_total, 6),
        "rounds": rounds,
    }
    return TrailResult(
        cipher="trivium", rounds=rounds, kind="boolean-gate-characteristic",
        status=status, probability_log2=logp,
        input_diff=f"{int(input_diff):020x}",
        output_diff="1" if solver.Value(out_final) else "0",
        trail=per_round, seconds=time.time() - t0,
        verified=verification["ok"] and abs(verify_total - logp) < 1e-6,
        verification=verification,
        model_boundary=f"first {rounds} of 1152 Trivium initialization clocks; key fixed 0",
        message="Boolean AND-gate differential weight; XOR is linear",
        active=active,
    )

