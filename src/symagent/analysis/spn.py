"""Generic SPN differential-characteristic search.

The existing PRESENT/GIFT/SIMON/SM4/SPECK modules are cipher-specific.  This
module is the first step towards a small, reusable *algorithm IR*: a cipher is
described by

* block size and S-box size;
* one S-box table shared by all cells;
* a GF(2)-linear layer, given either as a bit permutation or as a function on
  the integer state.

The CP-SAT model selects one DDT transition per S-box and propagates the
difference through the linear layer with XOR constraints.  It is deliberately
limited to the differential characteristic boundary: no key recovery, no
hulls, no probabilistic clustering.

For permutation layers the verifier is stronger: it independently re-applies
the permutation and re-reads every DDT entry from the S-box table.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ortools.sat.python import cp_model


def _log2(value: float) -> float:
    return math.log2(value)


def build_ddt(sbox: Sequence[int]) -> List[List[int]]:
    n = len(sbox)
    ddt = [[0] * n for _ in range(n)]
    for x in range(n):
        for din in range(n):
            ddt[din][sbox[x] ^ sbox[x ^ din]] += 1
    return ddt


def build_lat(sbox: Sequence[int]) -> List[List[int]]:
    n = len(sbox)
    lat = [[0] * n for _ in range(n)]
    for u in range(n):
        for v in range(n):
            value = 0
            for x in range(n):
                if ((x & u).bit_count() ^ (sbox[x] & v).bit_count()) & 1:
                    value -= 1
                else:
                    value += 1
            lat[u][v] = value
    return lat


def build_bct(sbox: Sequence[int]) -> List[List[int]]:
    """Boomerang Connectivity Table (Cid et al., EUROCRYPT 2018).

    ``BCT[a][b] = #{x : S^{-1}(S(x) ^ b) ^ S^{-1}(S(x ^ a) ^ b) == a}``.
    """
    n = len(sbox)
    inv = [0] * n
    for x, y in enumerate(sbox):
        inv[y] = x
    bct = [[0] * n for _ in range(n)]
    for a in range(n):
        for b in range(n):
            count = 0
            for x in range(n):
                if (inv[sbox[x] ^ b] ^ inv[sbox[x ^ a] ^ b]) == a:
                    count += 1
            bct[a][b] = count
    return bct


def build_dlct(sbox: Sequence[int]) -> List[List[int]]:
    """Differential-Linear Connectivity Table (Bar-On et al., EUROCRYPT 2019).

    ``DLCT[a][b] = #{x : <b, S(x) ^ S(x ^ a)> == 0} - n/2``;
    correlation is ``2 * DLCT[a][b] / n``.
    """
    n = len(sbox)
    half = n // 2
    dlct = [[0] * n for _ in range(n)]
    for a in range(n):
        for b in range(n):
            zeros = 0
            for x in range(n):
                if (((sbox[x] ^ sbox[x ^ a]) & b).bit_count() & 1) == 0:
                    zeros += 1
            dlct[a][b] = zeros - half
    return dlct


def sbox_algebraic_degree(sbox: Sequence[int]) -> Dict[str, Any]:
    """Compute coordinate and max algebraic degree via Mobius transform (ANF)."""
    n = len(sbox)
    bits = int(math.log2(n))
    coord_degrees: List[int] = []
    for bit in range(bits):
        anf = [(sbox[x] >> bit) & 1 for x in range(n)]
        for i in range(bits):
            step = 1 << i
            for mask in range(n):
                if mask & step:
                    anf[mask] ^= anf[mask ^ step]
        deg = max((mask.bit_count() for mask, coeff in enumerate(anf) if coeff), default=0)
        coord_degrees.append(deg)
    return {
        "max_degree": max(coord_degrees, default=0),
        "min_coordinate_degree": min(coord_degrees, default=0),
        "coordinate_degrees": coord_degrees,
    }


def sbox_profile(sbox: Sequence[int], include_tables: bool = False) -> Dict[str, Any]:
    """Comprehensive cryptographic profile of a bijective S-box."""
    n = len(sbox)
    if not _is_power_of_two(n):
        raise ValueError("S-box length must be a power of two")
    if len(set(sbox)) != n:
        raise ValueError("S-box must be a permutation")
    bits = int(math.log2(n))
    ddt = build_ddt(sbox)
    du = max(ddt[a][b] for a in range(1, n) for b in range(n))
    fixed_points = [x for x, y in enumerate(sbox) if x == y]
    is_involution = all(sbox[sbox[x]] == x for x in range(n))
    deg = sbox_algebraic_degree(sbox)
    out: Dict[str, Any] = {
        "bits": bits,
        "size": n,
        "differential_uniformity": du,
        "max_diff_prob_log2": round(math.log2(du / n), 6),
        "is_apn": du == 2,
        "algebraic_degree": deg["max_degree"],
        "min_coordinate_degree": deg["min_coordinate_degree"],
        "coordinate_degrees": deg["coordinate_degrees"],
        "fixed_points_count": len(fixed_points),
        "fixed_points": fixed_points[:16],
        "is_involution": is_involution,
    }
    if bits <= 6:
        lat = build_lat(sbox)
        max_lat = max(abs(lat[u][v]) for u in range(1, n) for v in range(1, n))
        bct = build_bct(sbox)
        bu = max(bct[a][b] for a in range(1, n) for b in range(1, n))
        dlct = build_dlct(sbox)
        dlct_max = max(abs(dlct[a][b]) for a in range(1, n) for b in range(1, n))
        out.update({
            "linearity": max_lat,
            "max_linear_corr_log2": round(math.log2(max_lat / n), 6) if max_lat else None,
            "nonlinearity": round((n - max_lat) / 2.0, 3),
            "boomerang_uniformity": bu,
            "max_bct_prob_log2": round(math.log2(bu / n), 6),
            "dlct_max_abs": dlct_max,
            "max_dlct_corr_log2": round(math.log2(2.0 * dlct_max / n), 6) if dlct_max else None,
        })
        if include_tables and bits <= 4:
            out["ddt"] = ddt
            out["lat"] = lat
            out["bct"] = bct
            out["dlct"] = dlct
    return out


def _gf2_inverse_rows(rows: Sequence[int], bits: int) -> Tuple[int, ...]:
    """Invert a GF(2) matrix whose row j is an input-bit mask for output j."""
    work = [(rows[j], 1 << j) for j in range(bits)]
    for col in range(bits):
        pivot = next((r for r in range(col, bits) if (work[r][0] >> col) & 1), None)
        if pivot is None:
            raise ValueError("linear layer is not invertible")
        work[col], work[pivot] = work[pivot], work[col]
        for r in range(bits):
            if r != col and ((work[r][0] >> col) & 1):
                work[r] = (work[r][0] ^ work[col][0], work[r][1] ^ work[col][1])
    inv = []
    for r in range(bits):
        if work[r][0] != 1 << r:
            # Columns may need reordering after elimination; read the right block.
            raise ValueError("GF(2) inversion failed")
        inv.append(work[r][1])
    return tuple(inv)


def _inverse_transpose_rows(linear_rows: Sequence[int], bits: int) -> Tuple[int, ...]:
    inv = _gf2_inverse_rows(linear_rows, bits)
    out = []
    for j in range(bits):
        mask = 0
        for i in range(bits):
            if (inv[i] >> j) & 1:
                mask |= 1 << i
        out.append(mask)
    return tuple(out)


def _hex_width(bits: int) -> int:
    return (bits + 3) // 4


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


_LINEAR_ROWS_CACHE: Dict[Tuple[Any, ...], Tuple[int, ...]] = {}
_LINEAR_TRANSPOSE_CACHE: Dict[Tuple[Any, ...], Tuple[int, ...]] = {}
_LINEAR_INV_TRANSPOSE_CACHE: Dict[Tuple[Any, ...], Tuple[int, ...]] = {}


@dataclass(frozen=True)
class SpnSpec:
    """A minimal SPN description.

    ``perm`` maps an output bit to its input bit (LSB indexing):
    ``next[j] = current[perm[j]]``.  Alternatively, ``linear_fn`` is any
    GF(2)-linear function on the integer state.  Exactly one is required.
    """

    name: str
    block_bits: int
    sbox: Tuple[int, ...]
    sbox_bits: int
    perm: Optional[Tuple[int, ...]] = None
    linear_fn: Optional[Callable[[int], int]] = None
    groups: Optional[Tuple[Tuple[int, ...], ...]] = None
    rounds: Optional[int] = None
    special_final: bool = False

    def __post_init__(self) -> None:
        if self.block_bits <= 0:
            raise ValueError("block_bits must be positive")
        if not _is_power_of_two(len(self.sbox)):
            raise ValueError("S-box length must be a power of two")
        if self.sbox_bits != int(math.log2(len(self.sbox))):
            raise ValueError("sbox_bits does not match the S-box length")
        if (self.perm is None) == (self.linear_fn is None):
            raise ValueError("provide exactly one of perm or linear_fn")
        if self.perm is not None:
            if len(self.perm) != self.block_bits:
                raise ValueError("perm length must equal block_bits")
            if sorted(self.perm) != list(range(self.block_bits)):
                raise ValueError("perm must be a permutation of 0..block_bits-1")
        if self.groups is not None:
            seen = [bit for group in self.groups for bit in group]
            if sorted(seen) != list(range(self.block_bits)):
                raise ValueError("groups must partition 0..block_bits-1")

    @property
    def ddt(self) -> List[List[int]]:
        return build_ddt(self.sbox)

    @property
    def lat(self) -> List[List[int]]:
        return build_lat(self.sbox)

    @property
    def bct(self) -> List[List[int]]:
        return build_bct(self.sbox)

    @property
    def dlct(self) -> List[List[int]]:
        return build_dlct(self.sbox)

    @property
    def groups_resolved(self) -> Tuple[Tuple[int, ...], ...]:
        if self.groups is not None:
            return self.groups
        n = self.sbox_bits
        return tuple(tuple(range(i, i + n)) for i in range(0, self.block_bits, n))

    def _cache_key(self) -> Tuple[Any, ...]:
        return (self.name, self.block_bits, self.perm, id(self.linear_fn))

    @property
    def linear_rows(self) -> Tuple[int, ...]:
        """Return output-bit -> XOR mask of input bits (cached, O(n) basis probes)."""
        key = self._cache_key()
        cached = _LINEAR_ROWS_CACHE.get(key)
        if cached is not None:
            return cached
        if self.perm is not None:
            result = tuple(1 << self.perm[j] for j in range(self.block_bits))
            _LINEAR_ROWS_CACHE[key] = result
            return result
        assert self.linear_fn is not None
        # Compute all basis column images in O(block_bits) calls instead of O(block_bits^2)
        cols = [self.linear_fn(1 << i) for i in range(self.block_bits)]
        rows: List[int] = [0] * self.block_bits
        for i, img in enumerate(cols):
            bit_i = 1 << i
            x = img
            while x:
                lsb = x & -x
                j = lsb.bit_length() - 1
                rows[j] |= bit_i
                x ^= lsb
        # Cheap linearity check: L(a^b) must equal L(a)^L(b).
        full_mask = (1 << self.block_bits) - 1
        probes = [1, 2, 3, 0x5A5A5A5A & full_mask, 0xA5A5A5A5 & full_mask]
        for a in probes:
            for b in probes:
                if self.linear_fn(a ^ b) != (self.linear_fn(a) ^ self.linear_fn(b)):
                    raise ValueError(f"{self.name}: linear_fn is not GF(2)-linear")
        result = tuple(rows)
        _LINEAR_ROWS_CACHE[key] = result
        return result

    @property
    def linear_transpose_rows(self) -> Tuple[int, ...]:
        key = self._cache_key()
        cached = _LINEAR_TRANSPOSE_CACHE.get(key)
        if cached is not None:
            return cached
        rows = self.linear_rows
        trows = [0] * self.block_bits
        for j, rmask in enumerate(rows):
            bit_j = 1 << j
            x = rmask
            while x:
                lsb = x & -x
                i = lsb.bit_length() - 1
                trows[i] |= bit_j
                x ^= lsb
        result = tuple(trows)
        _LINEAR_TRANSPOSE_CACHE[key] = result
        return result

    @property
    def linear_inverse_transpose_rows(self) -> Tuple[int, ...]:
        key = self._cache_key()
        cached = _LINEAR_INV_TRANSPOSE_CACHE.get(key)
        if cached is not None:
            return cached
        result = _inverse_transpose_rows(self.linear_rows, self.block_bits)
        _LINEAR_INV_TRANSPOSE_CACHE[key] = result
        return result


def apply_linear(spec: SpnSpec, value: int) -> int:
    out = 0
    for j, mask in enumerate(spec.linear_rows):
        if (mask & value).bit_count() & 1:
            out |= 1 << j
    return out


def apply_inverse_transpose(spec: SpnSpec, value: int) -> int:
    out = 0
    for j, mask in enumerate(spec.linear_inverse_transpose_rows):
        if (mask & value).bit_count() & 1:
            out |= 1 << j
    return out


def _allowed_transitions(ddt: List[List[int]], sbox_bits: int) -> List[Tuple[int, int, float]]:
    n = 1 << sbox_bits
    out: List[Tuple[int, int, float]] = []
    for din in range(n):
        for dout in range(n):
            count = ddt[din][dout]
            if count:
                out.append((din, dout, _log2(count / float(n))))
    return out


@dataclass
class SpnResult:
    cipher: str
    rounds: int
    objective: str
    status: str
    active_sboxes: Optional[int]
    probability_log2: Optional[float]
    input_diff: Optional[str]
    output_diff: Optional[str]
    trail: List[Dict[str, Any]]
    solve_seconds: float
    method: str = "differential"
    message: str = ""
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False

    def as_dict(self) -> Dict[str, Any]:
        data = {
            "cipher": self.cipher,
            "method": self.method,
            "rounds": self.rounds,
            "objective": self.objective,
            "status": self.status,
            "active_sboxes": self.active_sboxes,
            "probability_log2": self.probability_log2,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "solve_seconds": self.solve_seconds,
            "message": self.message,
            "verification": self.verification,
            "verified": self.verified,
        }
        if self.method == "linear":
            data["correlation_log2"] = self.probability_log2
            data["input_mask"] = self.input_diff
            data["output_mask"] = self.output_diff
        return data


class SpnCPSATModel:
    def __init__(self, spec: SpnSpec, rounds: int, objective: str = "weight",
                 input_diff: Optional[int] = None, output_diff: Optional[int] = None):
        if rounds < 1:
            raise ValueError("rounds must be >= 1")
        if objective not in ("weight", "active"):
            raise ValueError("objective must be 'weight' or 'active'")
        self.spec = spec
        self.rounds = rounds
        self.objective = objective
        self.input_diff = input_diff
        self.output_diff = output_diff
        self.final_linear = not (spec.special_final and spec.rounds == rounds)
        self.model = cp_model.CpModel()
        self.x: Dict[Tuple[int, int], Any] = {}
        self.y: Dict[Tuple[int, int], Any] = {}
        self.selectors: Dict[Tuple[int, int, int, int], Any] = {}
        self.allowed = _allowed_transitions(spec.ddt, spec.sbox_bits)
        self._build()

    def _x(self, r: int, i: int):
        key = (r, i)
        if key not in self.x:
            self.x[key] = self.model.NewBoolVar(f"x_{r}_{i}")
        return self.x[key]

    def _y(self, r: int, i: int):
        key = (r, i)
        if key not in self.y:
            self.y[key] = self.model.NewBoolVar(f"y_{r}_{i}")
        return self.y[key]

    def _s(self, r: int, j: int, din: int, dout: int):
        key = (r, j, din, dout)
        if key not in self.selectors:
            self.selectors[key] = self.model.NewBoolVar(f"s_{r}_{j}_{din}_{dout}")
        return self.selectors[key]

    def _build(self) -> None:
        bits = self.spec.block_bits
        R = self.rounds
        for r in range(R + 1):
            for i in range(bits):
                self._x(r, i)
        for r in range(R):
            for i in range(bits):
                self._y(r, i)

        objective_terms = []
        for r in range(R):
            for j, group in enumerate(self.spec.groups_resolved):
                selectors = []
                for din, dout, logp in self.allowed:
                    s = self._s(r, j, din, dout)
                    selectors.append(s)
                    for k, bit in enumerate(group):
                        self.model.Add(self._x(r, bit) == ((din >> k) & 1)).OnlyEnforceIf(s)
                        self.model.Add(self._y(r, bit) == ((dout >> k) & 1)).OnlyEnforceIf(s)
                    if din == 0 and dout == 0:
                        weight = 0
                    elif self.objective == "active":
                        weight = 1
                    else:
                        weight = int(round(-logp * 1000))
                    if weight > 0:
                        objective_terms.append(weight * s)
                self.model.AddExactlyOne(selectors)

        for r in range(R):
            if r == R - 1 and self.output_diff is None:
                # Final linear layer is a GF(2) bijection onto unconstrained x[R];
                # _extract computes after_linear analytically, so omitting these
                # redundant parity equations preserves exact optimality while
                # dramatically accelerating dense linear-layer ciphers (e.g. Spook).
                continue
            use_linear = self.final_linear or r != R - 1
            if not use_linear:
                for i in range(bits):
                    self.model.Add(self._x(r + 1, i) == self._y(r, i))
                continue
            for j, mask in enumerate(self.spec.linear_rows):
                variables = [self._y(r, i) for i in range(bits) if (mask >> i) & 1]
                if not variables:
                    self.model.Add(self._x(r + 1, j) == 0)
                elif len(variables) == 1:
                    self.model.Add(self._x(r + 1, j) == variables[0])
                else:
                    self.model.AddBoolXOr(variables + [self._x(r + 1, j).Not()])

        if self.input_diff is not None:
            for i in range(bits):
                self.model.Add(self._x(0, i) == ((self.input_diff >> i) & 1))
        else:
            self.model.AddBoolOr([self._x(0, i) for i in range(bits)])

        if self.output_diff is not None:
            for i in range(bits):
                self.model.Add(self._x(R, i) == ((self.output_diff >> i) & 1))
        else:
            self.model.AddBoolOr([self._y(R - 1, i) for i in range(bits)])

        self.objective_expr = sum(objective_terms)
        self.model.Minimize(self.objective_expr)


def _extract(solver: cp_model.CpSolver, model: SpnCPSATModel, status: str,
             elapsed: float) -> SpnResult:
    spec = model.spec
    width = _hex_width(spec.block_bits)
    per_round: List[Dict[str, Any]] = []
    active = 0
    logp = 0.0
    in_diff = 0
    out_diff = 0
    for r in range(model.rounds):
        sboxes = []
        state_in = 0
        after_sbox = 0
        for j, group in enumerate(spec.groups_resolved):
            chosen = None
            for din, dout, _ in model.allowed:
                s = model.selectors.get((r, j, din, dout))
                if s is not None and solver.Value(s) == 1:
                    chosen = (din, dout)
                    break
            if chosen is None:
                raise RuntimeError(f"no selector for round {r} sbox {j}")
            din, dout = chosen
            for k, bit in enumerate(group):
                if (din >> k) & 1:
                    state_in |= 1 << bit
                if (dout >> k) & 1:
                    after_sbox |= 1 << bit
            if din:
                active += 1
            count = spec.ddt[din][dout]
            if count:
                logp += math.log2(count / float(1 << spec.sbox_bits))
            sboxes.append({"index": j, "din": din, "dout": dout})
        use_linear = model.final_linear or r != model.rounds - 1
        after_linear = apply_linear(spec, after_sbox) if use_linear else after_sbox
        per_round.append(
            {
                "round": r + 1,
                "input_diff": f"{state_in:0{width}x}",
                "after_sbox": f"{after_sbox:0{width}x}",
                "after_linear": f"{after_linear:0{width}x}",
                "active_sboxes": sum(1 for s in sboxes if s.get("din")),
                "sboxes": sboxes,
            }
        )
        if r == 0:
            in_diff = state_in
        if r == model.rounds - 1:
            out_diff = after_linear
    return SpnResult(
        cipher=spec.name,
        rounds=model.rounds,
        objective=model.objective,
        status=status,
        active_sboxes=active,
        probability_log2=round(logp, 6),
        input_diff=f"{in_diff:0{width}x}",
        output_diff=f"{out_diff:0{width}x}",
        trail=per_round,
        solve_seconds=elapsed,
    )


def _allowed_linear(lat: List[List[int]], sbox_bits: int) -> List[Tuple[int, int, float, int]]:
    n = 1 << sbox_bits
    out: List[Tuple[int, int, float, int]] = []
    for u in range(n):
        for v in range(n):
            value = lat[u][v]
            if value:
                out.append((u, v, _log2(abs(value) / float(n)), 1 if value > 0 else -1))
    return out


class SpnLinearCPSATModel:
    def __init__(self, spec: SpnSpec, rounds: int, objective: str = "weight",
                 input_mask: Optional[int] = None, output_mask: Optional[int] = None):
        if rounds < 1:
            raise ValueError("rounds must be >= 1")
        if objective not in ("weight", "active"):
            raise ValueError("objective must be 'weight' or 'active'")
        self.spec = spec
        self.rounds = rounds
        self.objective = objective
        self.input_mask = input_mask
        self.output_mask = output_mask
        self.final_linear = not (spec.special_final and spec.rounds == rounds)
        self.model = cp_model.CpModel()
        self.u: Dict[Tuple[int, int], Any] = {}
        self.v: Dict[Tuple[int, int], Any] = {}
        self.selectors: Dict[Tuple[int, int, int, int], Any] = {}
        self.allowed = _allowed_linear(spec.lat, spec.sbox_bits)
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

        objective_terms = []
        for r in range(R):
            for j, group in enumerate(self.spec.groups_resolved):
                selectors = []
                for u, v, log2_abs, _ in self.allowed:
                    s = self._s(r, j, u, v)
                    selectors.append(s)
                    for k, bit in enumerate(group):
                        self.model.Add(self._u(r, bit) == ((u >> k) & 1)).OnlyEnforceIf(s)
                        self.model.Add(self._v(r, bit) == ((v >> k) & 1)).OnlyEnforceIf(s)
                    if u == 0 and v == 0:
                        weight = 0
                    elif self.objective == "active":
                        weight = 1
                    else:
                        weight = int(round(-log2_abs * 1000))
                    if weight > 0:
                        objective_terms.append(weight * s)
                self.model.AddExactlyOne(selectors)

        transpose = self.spec.linear_transpose_rows
        for r in range(R):
            if r == R - 1 and self.output_mask is None:
                # Final linear transpose is invertible onto unconstrained u[R];
                # _extract_linear computes after_linear analytically via (L^T)^-1.
                continue
            use_linear = self.final_linear or r != R - 1
            if not use_linear:
                for i in range(bits):
                    self.model.Add(self._u(r + 1, i) == self._v(r, i))
                continue
            for i, mask in enumerate(transpose):
                variables = [self._u(r + 1, j) for j in range(bits) if (mask >> j) & 1]
                if not variables:
                    self.model.Add(self._v(r, i) == 0)
                elif len(variables) == 1:
                    self.model.Add(self._v(r, i) == variables[0])
                else:
                    self.model.AddBoolXOr(variables + [self._v(r, i).Not()])

        if self.input_mask is not None:
            for i in range(bits):
                self.model.Add(self._u(0, i) == ((self.input_mask >> i) & 1))
        else:
            self.model.AddBoolOr([self._u(0, i) for i in range(bits)])
        if self.output_mask is not None:
            for i in range(bits):
                self.model.Add(self._u(R, i) == ((self.output_mask >> i) & 1))
        else:
            self.model.AddBoolOr([self._v(R - 1, i) for i in range(bits)])

        self.objective_expr = sum(objective_terms)
        self.model.Minimize(self.objective_expr)


def _extract_linear(solver: cp_model.CpSolver, model: SpnLinearCPSATModel,
                    status: str, elapsed: float) -> SpnResult:
    spec = model.spec
    width = _hex_width(spec.block_bits)
    per_round: List[Dict[str, Any]] = []
    active = 0
    log2_abs = 0.0
    sign = 1
    in_mask = 0
    out_mask = 0
    for r in range(model.rounds):
        sboxes = []
        state_in = 0
        after_sbox = 0
        for j, group in enumerate(spec.groups_resolved):
            chosen = None
            for u, v, _, _ in model.allowed:
                s = model.selectors.get((r, j, u, v))
                if s is not None and solver.Value(s) == 1:
                    chosen = (u, v)
                    break
            if chosen is None:
                raise RuntimeError(f"no selector for round {r} sbox {j}")
            u, v = chosen
            for k, bit in enumerate(group):
                if (u >> k) & 1:
                    state_in |= 1 << bit
                if (v >> k) & 1:
                    after_sbox |= 1 << bit
            if u:
                active += 1
            value = spec.lat[u][v]
            if value == 0:
                raise RuntimeError(f"zero LAT transition at round {r} sbox {j}")
            log2_abs += math.log2(abs(value) / float(1 << spec.sbox_bits))
            if value < 0:
                sign = -sign
            sboxes.append({"index": j, "u": u, "v": v, "lat": value})
        use_linear = model.final_linear or r != model.rounds - 1
        after_linear = apply_inverse_transpose(spec, after_sbox) if use_linear else after_sbox
        per_round.append(
            {
                "round": r + 1,
                "input_mask": f"{state_in:0{width}x}",
                "after_sbox": f"{after_sbox:0{width}x}",
                "after_linear": f"{after_linear:0{width}x}",
                "active_sboxes": sum(1 for s in sboxes if s.get("u")),
                "sboxes": sboxes,
            }
        )
        if r == 0:
            in_mask = state_in
        if r == model.rounds - 1:
            out_mask = after_linear
    return SpnResult(
        cipher=spec.name,
        rounds=model.rounds,
        objective=model.objective,
        status=status,
        active_sboxes=active,
        probability_log2=round(log2_abs, 6),
        input_diff=f"{in_mask:0{width}x}",
        output_diff=f"{out_mask:0{width}x}",
        trail=per_round,
        solve_seconds=elapsed,
        method="linear",
    )


def search_linear(spec: SpnSpec, rounds: int, objective: str = "weight",
                  timeout: float = 60.0, workers: int = 8, verbose: int = 0,
                  input_mask: Optional[int] = None,
                  output_mask: Optional[int] = None) -> SpnResult:
    t0 = time.time()
    try:
        model = SpnLinearCPSATModel(
            spec, rounds, objective=objective,
            input_mask=input_mask, output_mask=output_mask,
        )
    except Exception as exc:
        return SpnResult(spec.name, rounds, objective, "error", None, None, None, None,
                         [], time.time() - t0, method="linear", message=str(exc))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    solver.parameters.random_seed = 2026
    if verbose:
        solver.parameters.log_search_progress = True
    status_code = solver.Solve(model.model)
    status = solver.StatusName(status_code)
    elapsed = time.time() - t0
    if status_code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return SpnResult(spec.name, rounds, objective, status.lower(), None, None, None, None,
                         [], elapsed, method="linear", message="no linear trail found")
    result = _extract_linear(solver, model, status.lower(), elapsed)
    verification = verify_linear_trail(spec, result.trail, result.rounds)
    result.verification = verification
    result.verified = bool(verification.get("ok"))
    return result


def verify_linear_trail(spec: SpnSpec, trail: List[Dict[str, Any]],
                        rounds: Optional[int] = None) -> Dict[str, Any]:
    if not trail:
        return {"ok": False, "message": "empty trail"}
    expected_rounds = rounds if rounds is not None else len(trail)
    if len(trail) != expected_rounds:
        return {"ok": False, "message": "trail length does not match rounds"}
    log2_abs = 0.0
    sign = 1
    active = 0
    prev = None
    for entry in trail:
        state_in = int(entry["input_mask"], 16)
        after_sbox = int(entry["after_sbox"], 16)
        after_linear = int(entry["after_linear"], 16)
        if prev is not None and state_in != prev:
            return {"ok": False, "message": f"round {entry.get('round')}: boundary mismatch"}
        reconstructed_in = 0
        reconstructed_out = 0
        for item in entry.get("sboxes") or []:
            u = int(item["u"])
            v = int(item["v"])
            group = spec.groups_resolved[int(item["index"])]
            value = spec.lat[u][v]
            if value == 0:
                return {"ok": False, "message": f"round {entry.get('round')}: zero LAT transition"}
            log2_abs += math.log2(abs(value) / float(1 << spec.sbox_bits))
            if value < 0:
                sign = -sign
            if u:
                active += 1
            for k, bit in enumerate(group):
                if (u >> k) & 1:
                    reconstructed_in |= 1 << bit
                if (v >> k) & 1:
                    reconstructed_out |= 1 << bit
        if reconstructed_in != state_in or reconstructed_out != after_sbox:
            return {"ok": False, "message": f"round {entry.get('round')}: S-box mask mismatch"}
        expected_after = apply_inverse_transpose(spec, after_sbox)
        if entry is trail[-1] and spec.special_final and expected_rounds == spec.rounds:
            expected_after = after_sbox
        if expected_after != after_linear:
            return {"ok": False, "message": f"round {entry.get('round')}: linear layer mismatch"}
        prev = after_linear
    return {
        "ok": True,
        "correlation_log2": round(log2_abs, 6),
        "probability_log2": round(log2_abs, 6),
        "correlation_sign": sign,
        "active_sboxes": active,
        "rounds": expected_rounds,
        "boundary": f"{int(trail[0]['input_mask'], 16):x} -> {int(trail[-1]['after_linear'], 16):x}",
    }


def search(spec: SpnSpec, rounds: int, objective: str = "weight",
           timeout: float = 60.0, workers: int = 8, verbose: int = 0,
           input_diff: Optional[int] = None,
           output_diff: Optional[int] = None) -> SpnResult:
    t0 = time.time()
    try:
        model = SpnCPSATModel(
            spec, rounds, objective=objective,
            input_diff=input_diff, output_diff=output_diff,
        )
    except Exception as exc:
        return SpnResult(spec.name, rounds, objective, "error", None, None, None, None,
                         [], time.time() - t0, message=str(exc))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
    solver.parameters.num_search_workers = max(1, int(workers))
    solver.parameters.random_seed = 2026
    if verbose:
        solver.parameters.log_search_progress = True
    status_code = solver.Solve(model.model)
    status = solver.StatusName(status_code)
    elapsed = time.time() - t0
    if status_code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return SpnResult(spec.name, rounds, objective, status.lower(), None, None, None, None,
                         [], elapsed, message="no characteristic found")
    result = _extract(solver, model, status.lower(), elapsed)
    verification = verify_trail(spec, result.trail, result.rounds)
    result.verification = verification
    result.verified = bool(verification.get("ok"))
    return result


def verify_trail(spec: SpnSpec, trail: List[Dict[str, Any]],
                 rounds: Optional[int] = None) -> Dict[str, Any]:
    if not trail:
        return {"ok": False, "message": "empty trail"}
    expected_rounds = rounds if rounds is not None else len(trail)
    if len(trail) != expected_rounds:
        return {"ok": False, "message": "trail length does not match rounds"}
    logp = 0.0
    active = 0
    prev = None
    for entry in trail:
        state_in = int(entry["input_diff"], 16)
        after_sbox = int(entry["after_sbox"], 16)
        after_linear = int(entry["after_linear"], 16)
        if prev is not None and state_in != prev:
            return {"ok": False, "message": f"round {entry.get('round')}: boundary mismatch"}
        reconstructed_in = 0
        reconstructed_out = 0
        for item in entry.get("sboxes") or []:
            din = int(item["din"])
            dout = int(item["dout"])
            group = spec.groups_resolved[int(item["index"])]
            count = spec.ddt[din][dout]
            if count == 0:
                return {"ok": False, "message": f"round {entry.get('round')}: invalid DDT transition"}
            logp += math.log2(count / float(1 << spec.sbox_bits))
            if din:
                active += 1
            for k, bit in enumerate(group):
                if (din >> k) & 1:
                    reconstructed_in |= 1 << bit
                if (dout >> k) & 1:
                    reconstructed_out |= 1 << bit
        if reconstructed_in != state_in or reconstructed_out != after_sbox:
            return {"ok": False, "message": f"round {entry.get('round')}: S-box state mismatch"}
        expected_after = apply_linear(spec, after_sbox)
        if entry is trail[-1] and spec.special_final and expected_rounds == spec.rounds:
            expected_after = after_sbox
        if expected_after != after_linear:
            return {"ok": False, "message": f"round {entry.get('round')}: linear layer mismatch"}
        prev = after_linear
    return {
        "ok": True,
        "probability_log2": round(logp, 6),
        "active_sboxes": active,
        "rounds": expected_rounds,
        "boundary": f"{int(trail[0]['input_diff'], 16):x} -> {int(trail[-1]['after_linear'], 16):x}",
    }
