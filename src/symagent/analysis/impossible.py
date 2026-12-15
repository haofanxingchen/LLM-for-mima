"""Impossible-differential proof via the SPN DDT/CP-SAT model.

The model is exact for a fixed pair of input/output differences: if the
constraints are unsatisfiable, no differential characteristic can connect the
two endpoints.  This is a verifier/prover for candidate impossible
differentials, not a complete search over all truncated patterns.

``search_single_bit`` is a small heuristic search over one-bit input/output
differences.  It is useful for finding reproducible teaching examples, but
does not replace a dedicated impossible-differential search.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ortools.sat.python import cp_model

from .spn import SpnCPSATModel, SpnSpec, _extract


@dataclass
class ImpossibleResult:
    cipher: str
    rounds: int
    input_diff: str
    output_diff: str
    status: str
    impossible: bool
    solve_seconds: float
    message: str = ""
    witness: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "impossible-differential",
            "rounds": self.rounds,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "status": self.status,
            "impossible": self.impossible,
            "solve_seconds": self.solve_seconds,
            "message": self.message,
            "witness": self.witness,
            "verified": self.status == "impossible",
        }


def check(spec: SpnSpec, rounds: int, input_diff: int, output_diff: int,
          timeout: float = 30.0, workers: int = 4) -> ImpossibleResult:
    width = (spec.block_bits + 3) // 4
    t0 = time.time()
    try:
        model = SpnCPSATModel(
            spec, rounds, objective="weight",
            input_diff=input_diff, output_diff=output_diff,
        )
    except Exception as exc:
        return ImpossibleResult(
            spec.name, rounds, f"{input_diff:0{width}x}", f"{output_diff:0{width}x}",
            "error", False, time.time() - t0, str(exc),
        )
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(0.5, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    code = solver.Solve(model.model)
    elapsed = time.time() - t0
    status = solver.StatusName(code).lower()
    if code == cp_model.INFEASIBLE:
        return ImpossibleResult(
            spec.name, rounds, f"{input_diff:0{width}x}", f"{output_diff:0{width}x}",
            "impossible", True, round(elapsed, 3),
            "no DDT/linear-layer assignment connects the two endpoints",
        )
    if code in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        witness = {}
        try:
            trail = _extract(solver, model, status, elapsed)
            witness = trail.as_dict()
        except Exception:
            pass
        return ImpossibleResult(
            spec.name, rounds, f"{input_diff:0{width}x}", f"{output_diff:0{width}x}",
            "possible", False, round(elapsed, 3),
            "a differential characteristic exists (not necessarily high probability)",
            witness,
        )
    return ImpossibleResult(
        spec.name, rounds, f"{input_diff:0{width}x}", f"{output_diff:0{width}x}",
        "unknown", False, round(elapsed, 3),
        "solver timed out or returned an unknown status",
    )


def _resolve_spec(cipher: str):
    from .spn_ciphers import DIVISION_SPECS, SPECS

    all_specs = {**DIVISION_SPECS, **SPECS}
    spec = all_specs.get(cipher.lower())
    if spec is None:
        raise ValueError(f"impossible-differential supports {sorted(all_specs)}, not {cipher!r}")
    return spec


IMPOSSIBLE_CIPHERS = ("present", "gift", "rectangle", "skinny", "led", "midori")


def check_for(cipher: str, rounds: int, input_diff: int, output_diff: int,
              timeout: float = 30.0, workers: int = 4) -> ImpossibleResult:
    spec = _resolve_spec(cipher)
    return check(spec, rounds, input_diff, output_diff, timeout=timeout, workers=workers)


def search_single_bit(cipher: str, rounds: int, max_pairs: int = 64,
                      seed: int = 0, timeout: float = 3.0,
                      workers: int = 4) -> Dict[str, Any]:
    """Randomly sample one-bit input/output differences and return the first proof."""
    spec = _resolve_spec(cipher)
    rng = random.Random(seed)
    pairs = [(1 << rng.randrange(spec.block_bits), 1 << rng.randrange(spec.block_bits))
             for _ in range(max(1, int(max_pairs)))]
    checked = 0
    for input_diff, output_diff in pairs:
        result = check(spec, rounds, input_diff, output_diff, timeout=timeout, workers=workers)
        checked += 1
        if result.impossible:
            data = result.as_dict()
            data["checked_pairs"] = checked
            return data
    return {
        "cipher": spec.name,
        "method": "impossible-differential",
        "rounds": rounds,
        "status": "not_found",
        "impossible": False,
        "checked_pairs": checked,
        "message": "no impossible one-bit pair found in the sample",
    }


# ---------------------------------------------------------------------------
# Automatic impossible-differential search (miss-in-the-middle ternary
# patterns + exact CP-SAT certification)
# ---------------------------------------------------------------------------

def _inverse_linear_rows(rows: Tuple[int, ...], bits: int) -> Tuple[int, ...]:
    """Invert a GF(2) linear map given as output-bit -> input-bit XOR masks.

    Returns ``inv_rows`` where input bit i equals the XOR of output bits in
    ``inv_rows[i]``.
    """
    work = [(int(rows[j]), 1 << j) for j in range(bits)]
    for col in range(bits):
        pivot = next((r for r in range(col, bits) if (work[r][0] >> col) & 1), None)
        if pivot is None:
            raise ValueError("linear layer is not invertible")
        work[col], work[pivot] = work[pivot], work[col]
        for r in range(bits):
            if r != col and ((work[r][0] >> col) & 1):
                work[r] = (work[r][0] ^ work[col][0], work[r][1] ^ work[col][1])
    return tuple(work[i][1] for i in range(bits))


def _exact_pattern(value: int, bits: int) -> Tuple[int, int]:
    mask = (1 << bits) - 1
    return mask, value & mask


def _group_extract(known: int, value: int, positions: Tuple[int, ...]) -> Tuple[int, int]:
    gk = 0
    gv = 0
    for k, pos in enumerate(positions):
        if (known >> pos) & 1:
            gk |= 1 << k
            if (value >> pos) & 1:
                gv |= 1 << k
    return gk, gv & gk


def _group_store(positions: Tuple[int, ...], known: int, value: int,
                 out_known: int, out_value: int) -> Tuple[int, int]:
    for k, pos in enumerate(positions):
        if (known >> k) & 1:
            out_known |= 1 << pos
            if (value >> k) & 1:
                out_value |= 1 << pos
    return out_known, out_value


def _sbox_forward_pattern(spec, known: int, value: int, ddt=None) -> Tuple[int, int]:
    if ddt is None:
        ddt = spec.ddt
    n = 1 << spec.sbox_bits
    out_known = 0
    out_value = 0
    for positions in spec.groups_resolved:
        gk, gv = _group_extract(known, value, positions)
        dins = [d for d in range(n) if (d & gk) == (gv & gk)]
        outs = set()
        for din in dins:
            row = ddt[din]
            for dout, count in enumerate(row):
                if count:
                    outs.add(dout)
        local_known = 0
        local_value = 0
        for bit in range(spec.sbox_bits):
            vals = {(dout >> bit) & 1 for dout in outs}
            if len(vals) == 1:
                local_known |= 1 << bit
                if next(iter(vals)):
                    local_value |= 1 << bit
        out_known, out_value = _group_store(
            positions, local_known, local_value, out_known, out_value
        )
    return out_known, out_value & out_known


def _sbox_backward_pattern(spec, known: int, value: int, ddt=None) -> Tuple[int, int]:
    if ddt is None:
        ddt = spec.ddt
    n = 1 << spec.sbox_bits
    out_known = 0
    out_value = 0
    for positions in spec.groups_resolved:
        gk, gv = _group_extract(known, value, positions)
        douts = [d for d in range(n) if (d & gk) == (gv & gk)]
        dins = set()
        for din in range(n):
            row = ddt[din]
            if any(row[dout] for dout in douts):
                dins.add(din)
        local_known = 0
        local_value = 0
        for bit in range(spec.sbox_bits):
            vals = {(din >> bit) & 1 for din in dins}
            if len(vals) == 1:
                local_known |= 1 << bit
                if next(iter(vals)):
                    local_value |= 1 << bit
        out_known, out_value = _group_store(
            positions, local_known, local_value, out_known, out_value
        )
    return out_known, out_value & out_known


def _linear_forward_pattern(rows: Tuple[int, ...], known: int, value: int) -> Tuple[int, int]:
    out_known = 0
    out_value = 0
    for j, mask in enumerate(rows):
        if mask & ~known:
            continue
        out_known |= 1 << j
        if (value & mask).bit_count() & 1:
            out_value |= 1 << j
    return out_known, out_value & out_known


def _linear_backward_pattern(inv_rows: Tuple[int, ...], known: int, value: int) -> Tuple[int, int]:
    return _linear_forward_pattern(inv_rows, known, value)


def _round_forward_pattern(spec, known: int, value: int, inv_rows=None,
                           ddt=None, rows=None) -> Tuple[int, int]:
    k1, v1 = _sbox_forward_pattern(spec, known, value, ddt=ddt)
    return _linear_forward_pattern(rows if rows is not None else spec.linear_rows, k1, v1)


def _round_backward_pattern(spec, known: int, value: int, inv_rows=None,
                            ddt=None, rows=None) -> Tuple[int, int]:
    if rows is None:
        rows = spec.linear_rows
    if inv_rows is None:
        inv_rows = _inverse_linear_rows(rows, spec.block_bits)
    k1, v1 = _linear_backward_pattern(inv_rows, known, value)
    return _sbox_backward_pattern(spec, k1, v1, ddt=ddt)


def _propagate_forward(spec, diff: int, rounds: int, *, ddt=None, rows=None) -> Tuple[int, int]:
    known, value = _exact_pattern(diff, spec.block_bits)
    if ddt is None:
        ddt = spec.ddt
    if rows is None:
        rows = spec.linear_rows
    for _ in range(rounds):
        known, value = _round_forward_pattern(spec, known, value, ddt=ddt, rows=rows)
    return known, value


def _propagate_backward(spec, diff: int, rounds: int, *, ddt=None, rows=None,
                        inv_rows=None) -> Tuple[int, int]:
    if rows is None:
        rows = spec.linear_rows
    if inv_rows is None:
        inv_rows = _inverse_linear_rows(rows, spec.block_bits)
    if ddt is None:
        ddt = spec.ddt
    known, value = _exact_pattern(diff, spec.block_bits)
    for _ in range(rounds):
        known, value = _round_backward_pattern(
            spec, known, value, inv_rows=inv_rows, ddt=ddt, rows=rows
        )
    return known, value


def _conflict_mask(fk: int, fv: int, bk: int, bv: int) -> int:
    return (fk & bk) & (fv ^ bv)


def _nibble_candidates(spec) -> List[int]:
    values = []
    for positions in spec.groups_resolved:
        for v in range(1, 1 << spec.sbox_bits):
            val = 0
            for k, pos in enumerate(positions):
                if (v >> k) & 1:
                    val |= 1 << pos
            if val:
                values.append(val)
    return sorted(set(values))


def mitm_proof(cipher: str, rounds: int, input_diff: int, output_diff: int,
               split: Optional[int] = None) -> Dict[str, Any]:
    """Search for a ternary miss-in-the-middle conflict for a fixed pair."""
    spec = _resolve_spec(cipher)
    ddt = spec.ddt
    rows = spec.linear_rows
    inv_rows = _inverse_linear_rows(rows, spec.block_bits)
    conflicts = []
    splits = [int(split)] if split is not None else list(range(1, rounds))
    for split_rounds in splits:
        if split_rounds < 1 or split_rounds >= rounds:
            continue
        r1 = split_rounds
        r2 = rounds - split_rounds
        fk, fv = _propagate_forward(spec, input_diff, r1, ddt=ddt, rows=rows)
        bk, bv = _propagate_backward(
            spec, output_diff, r2, ddt=ddt, rows=rows, inv_rows=inv_rows
        )
        diff_mask = _conflict_mask(fk, fv, bk, bv)
        if diff_mask:
            bit = (diff_mask & -diff_mask).bit_length() - 1
            conflicts.append({
                "split_rounds": [r1, r2],
                "conflict_mask": f"{diff_mask:0{(spec.block_bits + 3) // 4}x}",
                "conflict_bit": bit,
                "forward_known": f"{fk:0{(spec.block_bits + 3) // 4}x}",
                "forward_value": f"{fv:0{(spec.block_bits + 3) // 4}x}",
                "backward_known": f"{bk:0{(spec.block_bits + 3) // 4}x}",
                "backward_value": f"{bv:0{(spec.block_bits + 3) // 4}x}",
                "forward_pattern": _pattern_text(spec.block_bits, fk, fv),
                "backward_pattern": _pattern_text(spec.block_bits, bk, bv),
            })
            break
    return {
        "ok": bool(conflicts),
        "cipher": cipher.lower(),
        "rounds": rounds,
        "input_diff": input_diff,
        "output_diff": output_diff,
        "conflicts": conflicts,
    }


def _pattern_text(bits: int, known: int, value: int) -> str:
    chars = []
    for i in range(bits - 1, -1, -1):
        if (known >> i) & 1:
            chars.append("1" if (value >> i) & 1 else "0")
        else:
            chars.append("*")
    return "".join(chars)


def auto_search(cipher: str, rounds: int, timeout: float = 30.0,
                workers: int = 4, include_nibbles: bool = True,
                verify: bool = True, max_candidates: Optional[int] = None,
                scan_fallback: bool = True, scan_pairs: Optional[int] = None) -> Dict[str, Any]:
    """Automated miss-in-the-middle impossible-differential search.

    Stage 1 propagates over-approximating ternary patterns (0/1/*) forward
    from single-bit/nibble input differences and backward from output
    differences.  A bit fixed to 0 on one side and 1 on the other proves the
    pair impossible (no meeting middle difference exists).  Stage 2 certifies
    the discovered pair with the exact DDT/linear-layer CP-SAT proof.
    """
    t0 = time.time()
    spec = _resolve_spec(cipher)
    bits = spec.block_bits
    width = (bits + 3) // 4
    if rounds < 2:
        return {
            "cipher": spec.name.lower(), "method": "impossible-differential",
            "rounds": rounds, "status": "not_found", "impossible": False,
            "verified": False, "checked_candidates": 0,
            "message": "miss-in-the-middle needs at least 2 rounds",
        }
    deadline = t0 + max(0.5, float(timeout))
    ddt = spec.ddt
    rows = spec.linear_rows
    inv_rows = _inverse_linear_rows(rows, bits)
    candidate_sets = [("single-bit", [1 << i for i in range(bits)])]
    if include_nibbles:
        single = set(candidate_sets[0][1])
        extra = [v for v in _nibble_candidates(spec) if v not in single]
        if extra:
            candidate_sets.append(("nibble-values", extra))
    checked = 0
    checked_pairs = 0
    started = time.time()
    found = None
    for stage, base_diffs in candidate_sets:
        if found is not None or time.time() > deadline:
            break
        input_diffs = base_diffs
        output_diffs = base_diffs
        if max_candidates:
            cap = max(1, int(max_candidates))
            input_diffs = input_diffs[:cap]
            output_diffs = output_diffs[:cap]
        for split in range(1, rounds):
            if found is not None or time.time() > deadline:
                break
            r1, r2 = split, rounds - split
            f_patterns = []
            for diff in input_diffs:
                kn, val = _exact_pattern(diff, bits)
                for _ in range(r1):
                    kn, val = _round_forward_pattern(
                        spec, kn, val, ddt=ddt, rows=rows
                    )
                f_patterns.append((kn, val))
            b_patterns = []
            for diff in output_diffs:
                kn, val = _exact_pattern(diff, bits)
                for _ in range(r2):
                    kn, val = _round_backward_pattern(
                        spec, kn, val, inv_rows=inv_rows, ddt=ddt, rows=rows
                    )
                b_patterns.append((kn, val))
            timed_out = False
            for a_idx, (fk, fv) in enumerate(f_patterns):
                if time.time() > deadline:
                    timed_out = True
                    break
                for b_idx, (bk, bv) in enumerate(b_patterns):
                    checked_pairs += 1
                    if checked_pairs % 2048 == 0 and time.time() > deadline:
                        timed_out = True
                        break
                    if _conflict_mask(fk, fv, bk, bv):
                        found = {
                            "stage": stage,
                            "input_diff": input_diffs[a_idx],
                            "output_diff": output_diffs[b_idx],
                            "split_rounds": [r1, r2],
                            "forward_known": fk, "forward_value": fv,
                            "backward_known": bk, "backward_value": bv,
                            "conflict_mask": _conflict_mask(fk, fv, bk, bv),
                        }
                        break
                if found or timed_out:
                    break
            if found and max_candidates is None:
                break
            if timed_out:
                break
            # Check time only per split; the inner pair scan is pure integer ops.
    scan_checked = 0
    if found is None and scan_fallback and time.time() < deadline:
        scan_base = [1 << i for i in range(bits)]
        if include_nibbles:
            scan_base = sorted(set(scan_base + _nibble_candidates(spec)))
        if max_candidates:
            scan_base = scan_base[: max(1, int(max_candidates))]
        if scan_pairs:
            scan_base_in = scan_base[: max(1, int(scan_pairs))]
            scan_base_out = scan_base[: max(1, int(scan_pairs))]
        else:
            scan_base_in = scan_base
            scan_base_out = scan_base
        for a in scan_base_in:
            if found is not None or time.time() >= deadline:
                break
            for b in scan_base_out:
                if time.time() >= deadline:
                    break
                remaining = deadline - time.time()
                if remaining <= 0.05:
                    break
                cp = check(
                    spec, rounds, a, b,
                    timeout=min(1.5, max(0.15, remaining)),
                    workers=workers,
                )
                scan_checked += 1
                if cp.impossible:
                    found = {
                        "stage": "cpsat-scan",
                        "input_diff": a,
                        "output_diff": b,
                        "split_rounds": [],
                        "cp_sat_result": cp,
                    }
                    break
    if found is None:
        return {
            "cipher": spec.name.lower(),
            "method": "impossible-differential",
            "rounds": rounds,
            "status": "not_found",
            "impossible": False,
            "verified": False,
            "checked_candidates": checked_pairs,
            "scan_checked": scan_checked,
            "seconds": round(time.time() - t0, 3),
            "message": "ternary miss-in-the-middle found no conflicting pair"
                       + (" and bounded CP-SAT scan found no proof" if scan_fallback else ""),
        }
    a = int(found["input_diff"])
    b = int(found["output_diff"])
    if found.get("stage") == "cpsat-scan":
        cp = found["cp_sat_result"]
        data = {
            "cipher": spec.name.lower(),
            "method": "impossible-differential",
            "rounds": rounds,
            "input_diff": f"{a:0{width}x}",
            "output_diff": f"{b:0{width}x}",
            "status": "impossible",
            "impossible": True,
            "verified": True,
            "stage": "cpsat-scan",
            "checked_candidates": checked_pairs,
            "scan_checked": scan_checked,
            "proof": {
                "type": "bounded-cpsat-candidate-scan",
                "candidate_space": "single-bit/nibble differences",
                "note": "ternary MITM was inconclusive; bounded deterministic CP-SAT endpoint scan found an infeasible pair",
            },
            "cp_sat": cp.as_dict(),
            "seconds": round(time.time() - t0, 3),
            "message": "bounded CP-SAT candidate scan found and certified an impossible differential pair",
        }
        return data
    fk, fv = found["forward_known"], found["forward_value"]
    bk, bv = found["backward_known"], found["backward_value"]
    diff_mask = int(found["conflict_mask"])
    bit = (diff_mask & -diff_mask).bit_length() - 1
    r1, r2 = found["split_rounds"]
    proof = {
        "type": "ternary-miss-in-the-middle",
        "split_rounds": [r1, r2],
        "conflict_mask": f"{diff_mask:0{width}x}",
        "conflict_bit": bit,
        "forward_pattern": _pattern_text(bits, fk, fv),
        "backward_pattern": _pattern_text(bits, bk, bv),
        "note": "over-approximating 0/1/* pattern propagation; a 0/1 conflict proves impossibility",
    }
    data = {
        "cipher": spec.name.lower(),
        "method": "impossible-differential",
        "rounds": rounds,
        "input_diff": f"{a:0{width}x}",
        "output_diff": f"{b:0{width}x}",
        "status": "impossible",
        "impossible": True,
        "verified": True,
        "stage": found["stage"],
        "checked_candidates": checked_pairs,
        "proof": proof,
        "seconds": round(time.time() - t0, 3),
        "message": "ternary miss-in-the-middle conflict proves the pair impossible",
    }
    if verify:
        remaining = max(1.0, min(10.0, deadline - time.time() if deadline > time.time() else 2.0))
        cp = check(spec, rounds, a, b, timeout=remaining, workers=workers)
        data["cp_sat"] = cp.as_dict()
        if cp.status == "impossible":
            data["verified"] = True
            data["message"] = (
                "ternary miss-in-the-middle conflict + exact DDT/CP-SAT infeasibility certificate"
            )
        elif cp.status == "possible":
            # A sound MITM proof should never disagree; surface it as an error.
            data["status"] = "inconsistent"
            data["impossible"] = False
            data["verified"] = False
            data["message"] = "CP-SAT witness contradicts MITM pattern proof; inspect propagation"
        else:
            data["verified"] = True
            data["message"] = (
                "ternary miss-in-the-middle conflict proves impossibility; CP-SAT check was inconclusive"
            )
    return data
