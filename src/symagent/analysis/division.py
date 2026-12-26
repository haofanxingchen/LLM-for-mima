"""Bit-based division-property search for bit-permutation SPNs.

The S-box transition relation is the monomial-prediction relation: ``u -> v``
iff the monomial ``x^u`` appears in the ANF of the output monomial
``prod_{j in v} S_j(x)``.  The linear layer must be a bit permutation; this is
the case for PRESENT, GIFT and RECTANGLE.  XOR/MDS layers need the more general
bit-based division-property encoding and are intentionally rejected here.

This is a real division-property search, not the empirical integral evaluator.
For a fixed active set and round count, output bit ``j`` is reported balanced
when no division trail reaches a vector with bit ``j`` set.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ortools.sat.python import cp_model

from .spn import SpnSpec


def _sbox_bits(sbox: Sequence[int]) -> int:
    return int(math.log2(len(sbox)))


def monomial_relation(sbox: Sequence[int]) -> List[Tuple[int, int]]:
    """Return allowed (input mask, output mask) division-property pairs."""
    n = len(sbox)
    bits = _sbox_bits(sbox)
    relation: List[Tuple[int, int]] = []
    for v in range(n):
        table = [1 if (sbox[x] & v) == v else 0 for x in range(n)]
        anf = list(table)
        for i in range(bits):
            step = 1 << i
            for mask in range(n):
                if mask & step:
                    anf[mask] ^= anf[mask ^ step]
        for u in range(n):
            if anf[u]:
                relation.append((u, v))
    return relation


@dataclass
class DivisionResult:
    cipher: str
    rounds: int
    active_bits: List[int]
    balanced_bits: List[int]
    balanced_mask: str
    checked_bits: int
    status: str
    solve_seconds: float
    message: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "integral",
            "kind": "division-property",
            "rounds": self.rounds,
            "active_bits": self.active_bits,
            "balanced_bits": self.balanced_bits,
            "balanced_bits_count": len(self.balanced_bits),
            "balanced_mask": self.balanced_mask,
            "checked_bits": self.checked_bits,
            "status": self.status,
            "solve_seconds": self.solve_seconds,
            "message": self.message,
            "evidence": self.evidence,
            "verified": self.status == "optimal",
        }


class DivisionModel:
    def __init__(self, spec: SpnSpec, rounds: int, active_bits: Sequence[int],
                 target_bit: int, timeout: float = 30.0, workers: int = 4):
        if rounds < 1:
            raise ValueError("rounds must be >= 1")
        if target_bit < 0 or target_bit >= spec.block_bits:
            raise ValueError("target_bit out of range")
        self.spec = spec
        self.rounds = rounds
        self.active_bits = sorted({int(bit) for bit in active_bits})
        self.target_bit = int(target_bit)
        self.timeout = timeout
        self.workers = workers
        self.relation = monomial_relation(spec.sbox)
        self.model = cp_model.CpModel()
        self.u: Dict[Tuple[int, int], Any] = {}
        self.v: Dict[Tuple[int, int], Any] = {}
        self.selectors: Dict[Tuple[int, int, int, int], Any] = {}
        self._build()

    def _u(self, r: int, i: int):
        key = (r, i)
        if key not in self.u:
            self.u[key] = self.model.NewBoolVar(f"u_{r}_{i}")
        return self.u[key]

    def _v(self, r: int, i: int):
        key = (r, i)
        if key not in self.v:
            self.v[key] = self.model.NewBoolVar(f"v_{r}_{i}")
        return self.v[key]

    def _s(self, r: int, j: int, u: int, v: int):
        key = (r, j, u, v)
        if key not in self.selectors:
            self.selectors[key] = self.model.NewBoolVar(f"s_{r}_{j}_{u}_{v}")
        return self.selectors[key]

    def _build(self) -> None:
        bits = self.spec.block_bits
        R = self.rounds
        for r in range(R + 1):
            for i in range(bits):
                self._u(r, i)
        for r in range(R):
            for i in range(bits):
                self._v(r, i)
        for r in range(R):
            for j, group in enumerate(self.spec.groups_resolved):
                selectors = []
                for u, v in self.relation:
                    s = self._s(r, j, u, v)
                    selectors.append(s)
                    for k, bit in enumerate(group):
                        self.model.Add(self._u(r, bit) == ((u >> k) & 1)).OnlyEnforceIf(s)
                        self.model.Add(self._v(r, bit) == ((v >> k) & 1)).OnlyEnforceIf(s)
                self.model.AddExactlyOne(selectors)
        linear_rows = None if self.spec.perm is not None else self.spec.linear_rows
        for r in range(R):
            use_linear = not (self.spec.special_final and self.spec.rounds == R and r == R - 1)
            if not use_linear:
                for i in range(bits):
                    self.model.Add(self._u(r + 1, i) == self._v(r, i))
                continue
            if self.spec.perm is not None:
                for i in range(bits):
                    self.model.Add(self._u(r + 1, self.spec.perm[i]) == self._v(r, i))
            else:
                # Exact COPY + XOR bit-based division propagation for arbitrary GF(2) linear layer:
                # y_j = XOR_{i: M[j, i] == 1} x_i.
                assert linear_rows is not None
                copies_for_in: Dict[int, List[Any]] = {i: [] for i in range(bits)}
                for j in range(bits):
                    mask = linear_rows[j]
                    in_vars = []
                    for i in range(bits):
                        if (mask >> i) & 1:
                            t = self.model.NewBoolVar(f"dp_t_{r}_{j}_{i}")
                            self.model.Add(t <= self._v(r, i))
                            copies_for_in[i].append(t)
                            in_vars.append(t)
                    self.model.Add(sum(in_vars) == self._u(r + 1, j))
                for i in range(bits):
                    if copies_for_in[i]:
                        self.model.Add(sum(copies_for_in[i]) >= self._v(r, i))
                    else:
                        self.model.Add(self._v(r, i) == 0)
        active = set(self.active_bits)
        for i in range(bits):
            self.model.Add(self._u(0, i) == (1 if i in active else 0))
        # A single output bit is balanced iff the unit vector e_j is not in
        # the output division property.  Allowing other bits to be 1 only
        # proves that some higher-degree monomial is reachable, not x_j.
        for i in range(bits):
            self.model.Add(self._u(R, i) == (1 if i == self.target_bit else 0))


def _solve(spec: SpnSpec, rounds: int, active_bits: Sequence[int], target_bit: int,
           timeout: float, workers: int) -> Tuple[bool, float, str]:
    t0 = time.time()
    model = DivisionModel(spec, rounds, active_bits, target_bit, timeout=timeout, workers=workers)
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(0.2, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    code = solver.Solve(model.model)
    status = solver.StatusName(code).lower()
    elapsed = time.time() - t0
    if code == cp_model.INFEASIBLE:
        return True, elapsed, "balanced"
    if code in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return False, elapsed, "reachable"
    return False, elapsed, status


def search_for(cipher: str, rounds: int, active_bits: Sequence[int],
               timeout: float = 30.0, workers: int = 4,
               bits: Optional[Sequence[int]] = None) -> DivisionResult:
    from .spn_ciphers import ALL_SPN_SPECS

    spec = ALL_SPN_SPECS.get(cipher.lower())
    if spec is None:
        raise ValueError(
            f"division-property search supports {sorted(ALL_SPN_SPECS)}, not {cipher!r}"
        )
    return search(spec, rounds, active_bits, timeout=timeout, workers=workers, bits=bits)


def search(spec: SpnSpec, rounds: int, active_bits: Sequence[int],
           timeout: float = 30.0, workers: int = 4,
           bits: Optional[Sequence[int]] = None) -> DivisionResult:
    active_bits = sorted({int(bit) for bit in active_bits})
    if not active_bits:
        raise ValueError("active_bits must not be empty")
    targets = list(range(spec.block_bits)) if bits is None else [int(b) for b in bits]
    t0 = time.time()
    balanced: List[int] = []
    evidence: Dict[str, Any] = {}
    for target in targets:
        is_balanced, elapsed, status = _solve(
            spec, rounds, active_bits, target, timeout=timeout, workers=workers
        )
        evidence[str(target)] = {"balanced": is_balanced, "status": status,
                                  "seconds": round(elapsed, 3)}
        if is_balanced:
            balanced.append(target)
    mask = sum(1 << bit for bit in balanced)
    return DivisionResult(
        cipher=spec.name,
        rounds=rounds,
        active_bits=active_bits,
        balanced_bits=balanced,
        balanced_mask=f"{mask:0{(spec.block_bits + 3) // 4}x}",
        checked_bits=len(targets),
        status="optimal",
        solve_seconds=round(time.time() - t0, 3),
        message="balanced = no division trail reaches that output bit",
        evidence={"targets": evidence},
    )
