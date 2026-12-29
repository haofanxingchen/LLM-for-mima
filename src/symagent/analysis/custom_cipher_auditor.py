"""Custom Cipher Designer & Automated Security Auditor (Zero-Code YAML/JSON -> Full Audit).

Allows cryptographers, students, and LLM agents to supply a brand-new or modified
symmetric SPN primitive specification (S-box table + bit permutation / preset +
block/key/round parameters) and automatically run a complete cryptanalytic audit:

1. Structural & bijectivity validation (S-box & permutation layer);
2. S-box cryptographic audit (DDT uniformity, LAT linearity, BCT/FBCT/DLCT,
   ANF algebraic degree, fixed points, and EUROCRYPT 2018 BCT invariants);
3. Concrete round evaluation + Strict Avalanche Criterion (SAC) diffusion curve
   over rounds 1..6;
4. Unified ``CipherDAG`` compilation + Mermaid topology export;
5. Exact OR-Tools CP-SAT differential & linear characteristic search + outer
   key-recovery stitching (with SVG & LaTeX TikZ propagation diagrams);
6. Formal DIMACS CNF & SMT-LIB2 model snippet export for external SAT/SMT solvers;
7. Side-by-side security comparison against PRESENT-80, GIFT-64, SKINNY-64, and MIDORI-64.
"""
from __future__ import annotations

import json
import math
import random
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

from . import cipher_ir, key_recovery_stitcher as kr, sbox_analyzer, spn, spn_ciphers


def _present_p64() -> List[int]:
    return [(16 * (i % 4) + (i // 4)) if i < 63 else 63 for i in range(64)]


def _gift_p64() -> List[int]:
    out = [0] * 64
    for i in range(64):
        out[i] = 4 * (i // 16) + 16 * ((3 * ((i % 16) // 4) + (i % 4)) % 4) + (i % 4)
    return out


def _bit_rot_perm(n_bits: int, shift: int) -> List[int]:
    return [((i * 5 + shift) % n_bits) for i in range(n_bits)]


def _make_nibble_spread_perm(n_bits: int) -> List[int]:
    """PRESENT-style cross-nibble spreading bit permutation for any multiple-of-4 block width."""
    if n_bits == 64:
        return _present_p64()
    n_nib = n_bits // 4
    perm = [0] * n_bits
    for i in range(n_bits):
        nib = i // 4
        bit = i % 4
        dst_nib = (bit * (n_nib // 4) + (nib // 4)) % n_nib if n_nib >= 4 else (nib + bit) % n_nib
        dst_bit = nib % 4
        idx = dst_nib * 4 + dst_bit
        perm[i] = idx
    if len(set(perm)) != n_bits:
        # Guaranteed bijection spreading adjacent bits across distinct nibbles
        stride = n_nib
        perm = [((i % 4) * stride + (i // 4)) % n_bits for i in range(n_bits)]
    return perm


CUSTOM_CIPHER_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "present_custom_sbox": {
        "name": "CustomSPN-64 (PRESENT-like + Serpent-S0)",
        "block_bits": 64,
        "key_bits": 80,
        "total_rounds": 24,
        "sbox": [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
        "permutation_preset": "present64",
        "notes": "Replaces PRESENT S-box with Serpent S0 (optimal DU=4, Lin=8, deg=3) over PRESENT bit-permutation.",
    },
    "gift64_variant": {
        "name": "GIFT64-CustomS (PRINCE S-box)",
        "block_bits": 64,
        "key_bits": 128,
        "total_rounds": 28,
        "sbox": [0xB, 0xF, 0x3, 0x2, 0xA, 0xC, 0x9, 0x1, 0x6, 0x7, 0x8, 0x0, 0xE, 0x5, 0xD, 0x4],
        "permutation_preset": "gift64",
        "notes": "Combines PRINCE 4-bit S-box with GIFT-64 bit permutation.",
    },
    "mini32_toy_spn": {
        "name": "MiniSPN-32 (Fast Research Toy)",
        "block_bits": 32,
        "key_bits": 64,
        "total_rounds": 12,
        "sbox": [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2],
        "permutation_preset": "spread",
        "notes": "32-bit 8-nibble SPN for sub-second experimentation and teaching.",
    },
}


def parse_custom_spec(raw: Any) -> Dict[str, Any]:
    """Parse and validate a custom SPN cipher specification from YAML string, JSON string, or dict."""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ValueError("Empty custom cipher specification.")
        try:
            obj = yaml.safe_load(text)
        except Exception as exc:
            raise ValueError(f"Failed to parse YAML/JSON spec: {exc}") from exc
    elif isinstance(raw, dict):
        obj = dict(raw)
    else:
        raise ValueError("Specification must be a YAML/JSON string or dict.")

    if not isinstance(obj, dict):
        raise ValueError("Specification root must be a mapping/object.")

    name = str(obj.get("name") or "CustomSPN").strip()[:80]
    sbox_raw = obj.get("sbox")
    if isinstance(sbox_raw, str):
        tokens = [t for t in sbox_raw.replace(",", " ").split() if t]
        sbox = [int(t, 0) for t in tokens]
    elif isinstance(sbox_raw, list):
        sbox = [int(x, 0) if isinstance(x, str) else int(x) for x in sbox_raw]
    else:
        raise ValueError("Missing or invalid 'sbox' (expected list of 16 integers for 4-bit S-box).")

    if len(sbox) != 16:
        raise ValueError(f"Currently supports 4-bit bijective S-boxes (16 entries); got {len(sbox)}.")
    if sorted(sbox) != list(range(16)):
        raise ValueError("S-box must be a valid bijection (permutation of 0..15).")

    block_bits = int(obj.get("block_bits") or 64)
    if block_bits not in (16, 32, 64):
        raise ValueError(f"Supported block_bits: 16, 32, or 64; got {block_bits}.")
    key_bits = int(obj.get("key_bits") or max(64, block_bits))
    if not (32 <= key_bits <= 256):
        raise ValueError(f"key_bits must be between 32 and 256; got {key_bits}.")
    total_rounds = int(obj.get("total_rounds") or 16)
    if not (2 <= total_rounds <= 64):
        raise ValueError(f"total_rounds must be between 2 and 64; got {total_rounds}.")

    perm_raw = obj.get("bit_permutation")
    preset = str(obj.get("permutation_preset") or "").strip().lower()
    if perm_raw is not None:
        if isinstance(perm_raw, str):
            perm = [int(t, 0) for t in perm_raw.replace(",", " ").split() if t]
        else:
            perm = [int(x) for x in perm_raw]
        perm_label = "custom_bit_permutation"
    elif preset in ("present", "present64") and block_bits == 64:
        perm = _present_p64()
        perm_label = "present64"
    elif preset in ("gift", "gift64") and block_bits == 64:
        perm = _gift_p64()
        perm_label = "gift64"
    else:
        perm = _make_nibble_spread_perm(block_bits)
        perm_label = preset or f"spread{block_bits}"

    if len(perm) != block_bits or sorted(perm) != list(range(block_bits)):
        raise ValueError(f"bit_permutation must be a bijection of 0..{block_bits - 1}; got len={len(perm)}.")

    return {
        "name": name,
        "block_bits": block_bits,
        "key_bits": key_bits,
        "total_rounds": total_rounds,
        "sbox_bits": 4,
        "sbox": sbox,
        "bit_permutation": perm,
        "permutation_label": perm_label,
        "notes": str(obj.get("notes") or "").strip(),
    }


def _eval_spn_rounds(
    state: int,
    sbox: Sequence[int],
    perm: Sequence[int],
    round_keys: Sequence[int],
    block_bits: int,
) -> int:
    n_nib = block_bits // 4
    st = state
    for rk in round_keys:
        st ^= rk
        sub = 0
        for i in range(n_nib):
            nib = (st >> (4 * i)) & 0xF
            sub |= sbox[nib] << (4 * i)
        nxt = 0
        for src, dst in enumerate(perm):
            if (sub >> src) & 1:
                nxt |= 1 << dst
        st = nxt
    return st


def _avalanche_curve(
    sbox: Sequence[int],
    perm: Sequence[int],
    block_bits: int,
    *,
    max_rounds: int = 6,
    trials: int = 48,
    seed: int = 2026,
) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    curve: List[Dict[str, Any]] = []
    for r in range(1, max_rounds + 1):
        rks = [rng.getrandbits(block_bits) for _ in range(r)]
        flips: List[int] = []
        for _ in range(trials):
            pt = rng.getrandbits(block_bits)
            bit = rng.randrange(block_bits)
            c1 = _eval_spn_rounds(pt, sbox, perm, rks, block_bits)
            c2 = _eval_spn_rounds(pt ^ (1 << bit), sbox, perm, rks, block_bits)
            flips.append((c1 ^ c2).bit_count())
        mean_hw = sum(flips) / float(len(flips))
        ratio = mean_hw / float(block_bits)
        curve.append({
            "round": r,
            "mean_hamming_weight": round(mean_hw, 2),
            "sac_ratio": round(ratio, 4),
            "ideal_gap": round(abs(ratio - 0.5), 4),
        })
    return curve


def _build_custom_dag(parsed: Dict[str, Any], rounds: int = 2) -> cipher_ir.CipherDAG:
    dag = cipher_ir.CipherDAG(parsed["name"])
    nb = parsed["block_bits"]
    perm = list(parsed["bit_permutation"])
    linear_rows = [0] * nb
    for src, dst in enumerate(perm):
        linear_rows[dst] = 1 << src
    cur = dag.add_node("pt", "INPUT", nb)
    for r in range(1, rounds + 1):
        rk = dag.add_node(f"rk{r}", "INPUT", nb)
        x = dag.add_node(f"ark{r}", "XOR", nb, inputs=[cur, rk])
        s = dag.add_node(f"sbox{r}", "SBOX", nb, inputs=[x], table=list(parsed["sbox"]))
        cur = dag.add_node(
            f"perm{r}",
            "LINEAR",
            nb,
            inputs=[s],
            linear_rows=linear_rows,
        )
    dag.add_node("ct", "OUTPUT", nb, inputs=[cur])
    return dag


def _export_custom_formal_snippets(spec: spn.SpnSpec, rounds: int = 2) -> Dict[str, Any]:
    """Generate valid DIMACS CNF & SMT-LIB2 differential-support model snippets for any custom SPN."""
    ddt = spn.build_ddt(spec.sbox)
    sbits = spec.sbox_bits
    n_bits = spec.block_bits
    perm_dst_to_src = list(spec.perm or range(n_bits))
    n_cells = len(spec.groups_resolved)

    # Compact SMT-LIB2 bitvector differential encoding
    smt_lines = [
        f"; SymAgent Custom Cipher SMT-LIB2 Differential Model ({spec.name}, {rounds}r, {n_bits}-bit)",
        "(set-logic QF_BV)",
        f"(define-fun ddt_ok ((dx (_ BitVec {sbits})) (dy (_ BitVec {sbits}))) Bool",
        "  (or",
    ]
    valid_pairs = 0
    for dx in range(1 << sbits):
        for dy in range(1 << sbits):
            if ddt[dx][dy] > 0:
                valid_pairs += 1
                smt_lines.append(f"    (and (= dx #x{dx:x}) (= dy #x{dy:x}))")
    smt_lines.append("  ))")
    for r in range(rounds + 1):
        smt_lines.append(f"(declare-const x_{r} (_ BitVec {n_bits}))")
    for r in range(rounds):
        smt_lines.append(f"(declare-const y_{r} (_ BitVec {n_bits}))")
    smt_lines.append(f"(assert (not (= x_0 (_ bv0 {n_bits}))))")
    for r in range(rounds):
        for ci in range(n_cells):
            lo, hi = ci * sbits, (ci + 1) * sbits - 1
            smt_lines.append(f"(assert (ddt_ok ((_ extract {hi} {lo}) x_{r}) ((_ extract {hi} {lo}) y_{r})))")
        # Permutation constraints: x_{r+1}[dst] == y_r[src] where perm_dst_to_src[dst] == src
        for dst, src in enumerate(perm_dst_to_src):
            smt_lines.append(
                f"(assert (= ((_ extract {dst} {dst}) x_{r + 1}) ((_ extract {src} {src}) y_{r})))"
            )
    smt_lines.append("(check-sat)")
    smt_text = "\n".join(smt_lines)

    # Compact DIMACS CNF header & clause count from prime-implicant DDT encoding
    cnf_sbox = sbox_analyzer.export_table_constraints(spec.sbox, table_kind="ddt")
    clauses = list(cnf_sbox.get("cnf_clauses") or [])
    clauses_per_sbox = len(clauses)
    est_vars = (rounds + 1) * n_bits + rounds * n_bits
    est_clauses = rounds * n_cells * clauses_per_sbox + rounds * n_bits * 2 + 1
    cnf_preview = [
        f"c SymAgent Custom Cipher DIMACS CNF ({spec.name}, {rounds}r)",
        f"c S-box DDT CNF clauses per nibble: {clauses_per_sbox} (compression={cnf_sbox.get('compression_ratio')}x)",
        f"p cnf {est_vars} {est_clauses}",
        " ".join(str(i) for i in range(1, n_bits + 1)) + " 0",
    ]
    for cl in clauses[:12]:
        cnf_preview.append(" ".join(str(lit) for lit in cl) + " 0")
    if clauses_per_sbox > 12:
        cnf_preview.append(f"c ... ({clauses_per_sbox - 12} more clauses per S-box)")

    return {
        "rounds": rounds,
        "ddt_valid_pairs": valid_pairs,
        "sbox_cnf_clauses": clauses_per_sbox,
        "sbox_milp_inequalities": len(cnf_sbox.get("milp_inequalities") or []),
        "estimated_total_cnf_vars": est_vars,
        "estimated_total_cnf_clauses": est_clauses,
        "smt2": smt_text,
        "cnf_preview": "\n".join(cnf_preview),
    }


def _solve_custom_linear_trail(spec: spn.SpnSpec, rounds: int, timeout: float = 6.0) -> Dict[str, Any]:
    """Exact CP-SAT linear trail search using LAT & transposed bit-permutation."""
    from ortools.sat.python import cp_model

    lat = spn.build_lat(spec.sbox)
    sbits = spec.sbox_bits
    s_size = 1 << sbits
    n_bits = spec.block_bits
    groups = spec.groups_resolved
    perm_dst_to_src = list(spec.perm or range(n_bits))

    lat_tuples: List[Tuple[int, ...]] = []
    max_w = 0
    for u in range(s_size):
        for v in range(s_size):
            val = abs(lat[u][v])
            if val <= 0:
                continue
            w_int = int(round(-math.log2(val / float(s_size)) * 10))
            max_w = max(max_w, w_int)
            lat_tuples.append(tuple([(u >> k) & 1 for k in range(sbits)] + [(v >> k) & 1 for k in range(sbits)] + [w_int]))

    model = cp_model.CpModel()
    x = [[model.NewBoolVar(f"lx_{r}_{b}") for b in range(n_bits)] for r in range(rounds + 1)]
    y = [[model.NewBoolVar(f"ly_{r}_{b}") for b in range(n_bits)] for r in range(rounds)]
    w_vars = []
    model.Add(sum(x[0]) >= 1)
    for r in range(rounds):
        for ci, grp in enumerate(groups):
            wv = model.NewIntVar(0, max_w, f"lw_{r}_{ci}")
            w_vars.append(wv)
            model.AddAllowedAssignments([x[r][b] for b in grp] + [y[r][b] for b in grp] + [wv], lat_tuples)
        for dst, src in enumerate(perm_dst_to_src):
            # Transpose of permutation bit mapping: y[r][src] == x[r+1][dst]
            model.Add(y[r][src] == x[r + 1][dst])

    model.Minimize(sum(w_vars))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = float(timeout)
    solver.parameters.num_search_workers = 4
    solver.parameters.random_seed = 2026
    status = solver.Solve(model)
    sname = solver.StatusName(status)
    if status not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return {"ok": False, "status": sname}
    in_mask = sum((1 << b) for b in range(n_bits) if solver.Value(x[0][b]))
    out_mask = sum((1 << b) for b in range(n_bits) if solver.Value(x[rounds][b]))
    corr_log2 = -round(sum(solver.Value(v) for v in w_vars) / 10.0, 3)
    return {
        "ok": True,
        "status": sname,
        "rounds": rounds,
        "correlation_log2": corr_log2,
        "elp_log2": round(2.0 * corr_log2, 3),
        "input_mask_hex": f"0x{in_mask:0{n_bits // 4}x}",
        "output_mask_hex": f"0x{out_mask:0{n_bits // 4}x}",
    }


def _stitch_custom_spn(
    spec: spn.SpnSpec,
    parsed: Dict[str, Any],
    diff_res: Dict[str, Any],
    *,
    r_in: int = 1,
    r_out: int = 1,
    empirical_trials: int = 32,
) -> Dict[str, Any]:
    """Run backward/forward cell-dependency stitching + empirical envelope check on an unregistered SpnSpec."""
    groups = spec.groups_resolved
    n_cells = len(groups)
    n_bits = spec.block_bits
    key_bits = int(parsed["key_bits"])
    total_rounds = int(parsed["total_rounds"])
    dist_rounds = int(diff_res["rounds"])
    delta_in = int(str(diff_res["input_diff"]), 16)
    delta_out = int(str(diff_res["output_diff"]), 16)
    prob_log2 = -abs(float(diff_res["probability_log2"]))

    fwd_adj, bwd_adj, fwd_rows, inv_rows = kr._cell_dependency_graph(spec)

    bwd_layers: List[Dict[str, Any]] = []
    cur = set(kr._state_active_cells(delta_in, groups))
    raw_k_in = 0
    for step in range(1, int(r_in) + 1):
        prev: set[int] = set()
        for c in cur:
            prev |= bwd_adj[c]
        sk = len(prev) * 4
        raw_k_in += sk
        bwd_layers.append({"round_offset": -step, "active_cells": sorted(prev), "active_count": len(prev), "subkey_bits": sk})
        cur = prev
    pt_active = sorted(cur)

    fwd_layers: List[Dict[str, Any]] = []
    cur_f = set(kr._state_active_cells(delta_out, groups))
    raw_k_out = 0
    for step in range(1, int(r_out) + 1):
        nxt: set[int] = set()
        for c in cur_f:
            nxt |= fwd_adj[c]
        sk = len(nxt) * 4
        raw_k_out += sk
        fwd_layers.append({"round_offset": dist_rounds + step, "post_linear_active": sorted(nxt), "active_count": len(nxt), "subkey_bits": sk})
        cur_f = nxt
    ct_active = sorted(cur_f)

    # Empirical diffusion envelope check
    rng = random.Random(2026)
    inv_sbox = kr._invert_sbox(spec.sbox)
    mask = (1 << n_bits) - 1
    bwd_ok, fwd_ok = 0, 0
    for _ in range(empirical_trials):
        x1 = rng.getrandbits(n_bits)
        x2 = x1 ^ delta_in
        for _r in range(int(r_in)):
            rk = rng.getrandbits(n_bits)
            x1 = kr._apply_sbox_layer(kr._apply_linear_rows(x1 ^ rk, inv_rows), inv_sbox, groups)
            x2 = kr._apply_sbox_layer(kr._apply_linear_rows(x2 ^ rk, inv_rows), inv_sbox, groups)
        if set(kr._state_active_cells((x1 ^ x2) & mask, groups)).issubset(set(pt_active)):
            bwd_ok += 1

        y1 = rng.getrandbits(n_bits)
        y2 = y1 ^ delta_out
        for _r in range(int(r_out)):
            rk = rng.getrandbits(n_bits)
            y1 = kr._apply_linear_rows(kr._apply_sbox_layer(y1, spec.sbox, groups), fwd_rows) ^ rk
            y2 = kr._apply_linear_rows(kr._apply_sbox_layer(y2, spec.sbox, groups), fwd_rows) ^ rk
        if set(kr._state_active_cells((y1 ^ y2) & mask, groups)).issubset(set(ct_active)):
            fwd_ok += 1

    complexity = kr._compute_attack_complexity(
        attack_mode="differential",
        block_bits=n_bits,
        key_bits=key_bits,
        total_cipher_rounds=total_rounds,
        dist_rounds=dist_rounds,
        r_in=int(r_in),
        r_out=int(r_out),
        dist_metric_log2=prob_log2,
        cell_bits=4,
        num_cells=n_cells,
        pt_active_cells=pt_active,
        ct_active_cells=ct_active,
        raw_k_in=raw_k_in,
        raw_k_out=raw_k_out,
        best_kb_rounds=None,
    )

    round_cells = [
        kr._state_active_cells(int(str(step_dict.get("input_diff", "0x0")), 16), groups)
        for step_dict in (diff_res.get("trail") or [])
    ]
    if diff_res.get("trail"):
        round_cells.append(kr._state_active_cells(delta_out, groups))

    stitch_dict = {
        "cipher": parsed["name"].lower().replace(" ", "_"),
        "cipher_name": parsed["name"],
        "family": "custom_spn_4bit",
        "attack_mode": "differential",
        "block_bits": n_bits,
        "key_bits": key_bits,
        "total_cipher_rounds": total_rounds,
        "distinguisher": {
            "source": "cp_sat_exact",
            "attack_mode": "differential",
            "rounds": dist_rounds,
            "delta_in_hex": diff_res["input_diff"],
            "delta_out_hex": diff_res["output_diff"],
            "probability_log2": round(prob_log2, 3),
            "active_sboxes": int(diff_res.get("active_sboxes", 0)),
            "round_active_cells": round_cells,
            "verified": bool(diff_res.get("verified", True)),
        },
        "stitching": {
            "r_in": int(r_in),
            "r_out": int(r_out),
            "total_attacked_rounds": dist_rounds + int(r_in) + int(r_out),
            "backward_layers": bwd_layers,
            "forward_layers": fwd_layers,
            "plaintext_active_cells": pt_active,
            "ciphertext_active_cells": ct_active,
            "raw_subkey_bits_in": raw_k_in,
            "raw_subkey_bits_out": raw_k_out,
            "effective_subkey_bits_guessed": min(key_bits, raw_k_in + raw_k_out),
            "ciphertext_filter_bits": max(0, n_cells - len(ct_active)) * 4,
        },
        "empirical_envelope_check": {
            "trials": empirical_trials,
            "backward_contained": bwd_ok,
            "forward_contained": fwd_ok,
            "verified": bwd_ok == empirical_trials and fwd_ok == empirical_trials,
        },
        "complexity": complexity,
        "verified": bool(diff_res.get("verified", True) and bwd_ok == empirical_trials and fwd_ok == empirical_trials),
    }
    return stitch_dict


def audit_custom_cipher(
    spec_input: Any,
    *,
    dist_rounds: int = 3,
    r_in: int = 1,
    r_out: int = 1,
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Run full automated cryptanalytic security audit on a user-supplied custom SPN specification."""
    t0 = time.perf_counter()
    parsed = parse_custom_spec(spec_input)
    sbox = parsed["sbox"]
    perm = parsed["bit_permutation"]
    n_bits = parsed["block_bits"]
    dr = max(2, min(int(dist_rounds), parsed["total_rounds"] - 1))

    # 1. S-box Cryptographic Audit
    s_prof = spn.sbox_profile(sbox, include_tables=False)
    bct_inv = sbox_analyzer.verify_boomerang_table_invariants(sbox)

    # 2. Concrete Avalanche (SAC) diffusion audit
    sac_curve = _avalanche_curve(sbox, perm, n_bits, max_rounds=min(6, parsed["total_rounds"]))
    full_diff_round = next((pt["round"] for pt in sac_curve if pt["ideal_gap"] <= 0.08), None)

    # 3. Unified CipherDAG + Mermaid topology
    dag = _build_custom_dag(parsed, rounds=2)
    mermaid = dag.to_mermaid()

    # 4. Build live SpnSpec (perm maps dst -> src) & run exact CP-SAT differential + linear trails
    perm_dst_to_src = [0] * n_bits
    for src, dst in enumerate(perm):
        perm_dst_to_src[dst] = src
    spec = spn.SpnSpec(
        name=parsed["name"],
        block_bits=n_bits,
        sbox=tuple(sbox),
        sbox_bits=4,
        perm=tuple(perm_dst_to_src),
        rounds=parsed["total_rounds"],
    )
    diff_res = spn.search(spec, rounds=dr, timeout=timeout).as_dict()
    lin_res = _solve_custom_linear_trail(spec, rounds=dr, timeout=timeout)

    # 5. Automated key-recovery stitching + SVG & TikZ attack diagrams
    eff_ri = min(int(r_in), max(0, parsed["total_rounds"] - dr))
    eff_ro = min(int(r_out), max(0, parsed["total_rounds"] - dr - eff_ri))
    stitch = _stitch_custom_spn(spec, parsed, diff_res, r_in=eff_ri, r_out=eff_ro)
    diagram_svg = kr.render_attack_svg(stitch)
    diagram_tikz = kr.render_attack_tikz(stitch)

    # 6. Formal SMT-LIB2 + DIMACS CNF export
    formal = _export_custom_formal_snippets(spec, rounds=min(dr, 3))

    # 7. Comparative benchmark & diagnostic recommendations
    du = int(s_prof.get("differential_uniformity", 16))
    lin = int(s_prof.get("linearity", 16))
    bu = int(s_prof.get("boomerang_uniformity", 16))
    raw_deg = s_prof.get("algebraic_degree", 0)
    deg = int(raw_deg.get("max_degree", 0) if isinstance(raw_deg, dict) else (raw_deg or 0))
    raw_fp = s_prof.get("fixed_points_count")
    fixed_pts = int(raw_fp) if raw_fp is not None else len(s_prof.get("fixed_points") or [])
    diff_per_r = abs(float(diff_res.get("probability_log2", 0.0))) / float(max(1, dr))
    lin_per_r = abs(float(lin_res.get("correlation_log2", 0.0))) / float(max(1, dr)) if lin_res.get("ok") else 0.0

    # Rough linear-extrapolation indicator for minimum rounds to exceed codebook (2^n)
    est_diff_bound_r = math.ceil(n_bits / max(0.25, diff_per_r))
    est_lin_bound_r = math.ceil((n_bits / 2.0) / max(0.25, lin_per_r)) if lin_per_r > 0 else 99
    safety_ratio = round(parsed["total_rounds"] / float(max(1, max(est_diff_bound_r, est_lin_bound_r))), 2)

    findings: List[str] = []
    if du > 4:
        findings.append(f"⚠️ S-box 差分均匀度 DU={du} > 4（4-bit 最优为 4），抗差分能力偏弱。")
    else:
        findings.append(f"✅ S-box 差分均匀度 DU={du} 达到 4-bit 理论最优值。")
    if lin > 8:
        findings.append(f"⚠️ S-box 线性度 LIN={lin} > 8（4-bit 最优为 8），抗线性逼近能力偏弱。")
    else:
        findings.append(f"✅ S-box 线性度 LIN={lin} 达到 4-bit 理论最优值。")
    if deg < 3:
        findings.append(f"⚠️ S-box 代数次数 deg={deg} < 3，易受高阶差分与积分攻击。")
    if fixed_pts > 0:
        findings.append(f"ℹ️ S-box 含 {fixed_pts} 个不动点，建议通过轮常数破坏不变子空间。")
    if full_diff_round is None or full_diff_round > 4:
        findings.append("⚠️ 前 4 轮内尚未达到理想雪崩扩散（SAC 偏差 > 0.08），建议增强置换层跨半字节扩散。")
    else:
        findings.append(f"✅ 第 {full_diff_round} 轮即达到近似完全雪崩扩散（SAC 偏差 ≤ 0.08）。")
    if safety_ratio < 1.25:
        findings.append(f"⚠️ 按 {dr} 轮特征速率估算，总轮数 {parsed['total_rounds']} 安全裕度偏紧（估算轮数比={safety_ratio}x）。")
    else:
        findings.append(f"✅ 总轮数 {parsed['total_rounds']} 相对 {dr} 轮特征衰减具有较充裕安全裕度（比值≈{safety_ratio}x）。")

    benchmarks = [
        {"cipher": parsed["name"] + " (Custom)", "block_bits": n_bits, "sbox_du": du, "sbox_lin": lin, "sbox_bu": bu, "sbox_deg": deg, "diff_w_per_r": round(diff_per_r, 2), "lin_c_per_r": round(lin_per_r, 2), "total_rounds": parsed["total_rounds"]},
        {"cipher": "PRESENT-80 (Ref)", "block_bits": 64, "sbox_du": 4, "sbox_lin": 8, "sbox_bu": 16, "sbox_deg": 3, "diff_w_per_r": 4.0, "lin_c_per_r": 2.0, "total_rounds": 31},
        {"cipher": "GIFT-64 (Ref)", "block_bits": 64, "sbox_du": 6, "sbox_lin": 8, "sbox_bu": 6, "sbox_deg": 3, "diff_w_per_r": 3.33, "lin_c_per_r": 1.67, "total_rounds": 28},
        {"cipher": "SKINNY-64 (Ref)", "block_bits": 64, "sbox_du": 4, "sbox_lin": 8, "sbox_bu": 4, "sbox_deg": 3, "diff_w_per_r": 4.67, "lin_c_per_r": 2.0, "total_rounds": 32},
        {"cipher": "MIDORI-64 (Ref)", "block_bits": 64, "sbox_du": 4, "sbox_lin": 8, "sbox_bu": 4, "sbox_deg": 3, "diff_w_per_r": 4.0, "lin_c_per_r": 2.0, "total_rounds": 16},
    ]

    return {
        "ok": True,
        "verified": bool(bct_inv.get("ok") and diff_res.get("verified") and stitch.get("verified")),
        "spec": parsed,
        "sbox_audit": {
            "differential_uniformity": du,
            "linearity": lin,
            "boomerang_uniformity": bu,
            "fbct_uniformity": bct_inv.get("fbct_uniformity"),
            "algebraic_degree": deg,
            "fixed_points": fixed_pts,
            "bct_invariants_ok": bool(bct_inv.get("ok")),
        },
        "avalanche_curve": sac_curve,
        "full_diffusion_round": full_diff_round,
        "differential_trail": diff_res,
        "linear_trail": lin_res,
        "key_recovery_stitch": stitch,
        "diagram_svg": diagram_svg,
        "diagram_tikz": diagram_tikz,
        "dag_mermaid": mermaid,
        "formal_models": formal,
        "benchmarks": benchmarks,
        "findings": findings,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }
