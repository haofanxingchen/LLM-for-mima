"""SAT-based differential characteristic search for PRESENT.

The model works on XOR differences.  Each PRESENT S-box is represented by a
selector for one allowed (input difference, output difference) transition from
the DDT.  A weighted partial MaxSAT solver minimises either the number of active
S-boxes or the total trail weight (-log2 of the trail probability).
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from pysat.card import CardEnc, EncType
from pysat.formula import IDPool, WCNF
from pysat.examples.rc2 import RC2

from ..ciphers.present import P_TABLE, SBOX

MASK64 = (1 << 64) - 1


def build_ddt() -> List[List[int]]:
    ddt = [[0] * 16 for _ in range(16)]
    for x in range(16):
        for din in range(16):
            dout = SBOX[x] ^ SBOX[x ^ din]
            ddt[din][dout] += 1
    return ddt


DDT = build_ddt()


def differential_uniformity() -> int:
    return max(DDT[din][dout] for din in range(1, 16) for dout in range(16))


def allowed_transitions() -> List[Tuple[int, int, float]]:
    """Return (din, dout, log2_probability) for every non-zero DDT entry."""
    out: List[Tuple[int, int, float]] = []
    for din in range(16):
        for dout in range(16):
            count = DDT[din][dout]
            if count:
                out.append((din, dout, math.log2(count / 16.0)))
    return out


ALLOWED = allowed_transitions()


@dataclass
class SearchResult:
    rounds: int
    objective: str
    status: str
    active_sboxes: Optional[int]
    probability_log2: Optional[float]
    input_diff: Optional[str]
    output_diff: Optional[str]
    trail: List[Dict[str, Any]]
    solve_seconds: float
    message: str = ""
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "rounds": self.rounds,
            "objective": self.objective,
            "status": self.status,
            "active_sboxes": self.active_sboxes,
            "probability_log2": self.probability_log2,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "solve_seconds": round(self.solve_seconds, 3),
            "message": self.message,
            "verification": self.verification,
            "verified": self.verified,
        }


class PresentDifferentialModel:
    def __init__(self, rounds: int, objective: str = "weight"):
        if rounds < 1:
            raise ValueError("rounds must be >= 1")
        if objective not in ("weight", "active"):
            raise ValueError("objective must be 'weight' or 'active'")
        self.rounds = rounds
        self.objective = objective
        self.vpool = IDPool()
        self.wcnf = WCNF()
        self.selector_info: Dict[int, Tuple[int, int, int, int]] = {}
        self._build()

    def _bit(self, round_index: int, bit: int) -> int:
        return self.vpool.id(("x", round_index, bit))

    def _ybit(self, round_index: int, bit: int) -> int:
        return self.vpool.id(("y", round_index, bit))

    def _add_hard(self, clause: List[int]) -> None:
        self.wcnf.append(clause)

    def _build(self) -> None:
        R = self.rounds
        for r in range(R + 1):
            for i in range(64):
                self._bit(r, i)
        for r in range(R):
            for i in range(64):
                self._ybit(r, i)

        for r in range(R):
            for j in range(16):
                selectors: List[int] = []
                for din, dout, logp in ALLOWED:
                    s = self.vpool.id(("s", r, j, din, dout))
                    self.selector_info[s] = (r, j, din, dout)
                    selectors.append(s)
                    # selector -> input difference bits
                    for k in range(4):
                        lit = self._bit(r, 4 * j + k)
                        self._add_hard([-s, lit if (din >> k) & 1 else -lit])
                    # selector -> output difference bits
                    for k in range(4):
                        lit = self._ybit(r, 4 * j + k)
                        self._add_hard([-s, lit if (dout >> k) & 1 else -lit])
                    # soft objective
                    if din == 0 and dout == 0:
                        weight = 0
                    elif self.objective == "active":
                        weight = 1
                    else:
                        weight = int(round(-logp * 1000))
                    if weight > 0:
                        self.wcnf.append([-s], weight=weight)

                # exactly one transition per S-box
                cnf = CardEnc.equals(selectors, bound=1, vpool=self.vpool, encoding=EncType.seqcounter)
                for clause in cnf.clauses:
                    self._add_hard(clause)

        # pLayer: y[r][i] == x[r+1][P(i)]
        for r in range(R):
            for i in range(64):
                y = self._ybit(r, i)
                x = self._bit(r + 1, P_TABLE[i])
                self._add_hard([-y, x])
                self._add_hard([y, -x])

        # Non-trivial characteristic: non-zero plaintext and ciphertext difference.
        self._add_hard([self._bit(0, i) for i in range(64)])
        self._add_hard([self._bit(R, i) for i in range(64)])


def _extract_trail(model: List[int], rounds: int, selector_info: Dict[int, Tuple[int, int, int, int]],
                   objective: str, solve_seconds: float) -> SearchResult:
    true = set(model)
    per_round: List[Dict[str, Any]] = []
    active = 0
    log2_prob = 0.0
    in_diff = 0
    out_diff = 0

    for r in range(rounds):
        sboxes = []
        state_in = 0
        state_after_sbox = 0
        for j in range(16):
            chosen = None
            for (sv, (rr, jj, din, dout)) in selector_info.items():
                if rr == r and jj == j and sv in true:
                    chosen = (din, dout)
                    break
            if chosen is None:
                raise RuntimeError(f"no selector for round {r} sbox {j}")
            din, dout = chosen
            state_in |= din << (4 * j)
            state_after_sbox |= dout << (4 * j)
            if din != 0:
                active += 1
            count = DDT[din][dout]
            if count:
                log2_prob += math.log2(count / 16.0)
            sboxes.append({"index": j, "din": din, "dout": dout})
        # pLayer consistency check
        from ..ciphers.present import p_layer

        permuted = p_layer(state_after_sbox)
        per_round.append(
            {
                "round": r + 1,
                "input_diff": f"{state_in:016x}",
                "after_sbox": f"{state_after_sbox:016x}",
                "after_p": f"{permuted:016x}",
                "active_sboxes": sum(1 for s in sboxes if s.get("din")),
                "sboxes": sboxes,
            }
        )
        if r == 0:
            in_diff = state_in
        if r == rounds - 1:
            out_diff = permuted

    return SearchResult(
        rounds=rounds,
        objective=objective,
        status="optimal" if objective == "weight" else "feasible",
        active_sboxes=active,
        probability_log2=round(log2_prob, 6),
        input_diff=f"{in_diff:016x}",
        output_diff=f"{out_diff:016x}",
        trail=per_round,
        solve_seconds=solve_seconds,
    )


def search(rounds: int, objective: str = "weight", timeout: float = 60.0,
           solver: str = "g3", verbose: int = 0) -> SearchResult:
    """Search one differential characteristic for ``rounds`` rounds."""
    t0 = time.time()
    try:
        model = PresentDifferentialModel(rounds=rounds, objective=objective)
    except Exception as exc:  # pragma: no cover - defensive
        return SearchResult(rounds, objective, "error", None, None, None, None, [], time.time() - t0, str(exc))

    rc2 = RC2(model.wcnf, solver=solver, verbose=verbose)
    interrupted = {"value": False}

    def _stop() -> None:
        interrupted["value"] = True
        try:
            rc2.interrupt()
        except Exception:
            pass

    timer = threading.Timer(timeout, _stop)
    timer.daemon = True
    timer.start()
    try:
        best = rc2.compute()
    except Exception as exc:
        elapsed = time.time() - t0
        status = "timeout" if interrupted["value"] else "error"
        return SearchResult(rounds, objective, status, None, None, None, None, [], elapsed, str(exc))
    finally:
        timer.cancel()
        rc2.delete()

    elapsed = time.time() - t0
    if best is None:
        status = "timeout" if interrupted["value"] else "infeasible"
        return SearchResult(rounds, objective, status, None, None, None, None, [], elapsed,
                            "solver returned no model")
    return _extract_trail(best, rounds, model.selector_info, objective, elapsed)


def verify_trail(trail: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Independently re-evaluate a trail from its recorded differences."""
    from ..ciphers.present import p_layer

    log2_prob = 0.0
    active = 0
    prev_after_p: Optional[int] = None
    for entry in trail:
        state_in = int(entry["input_diff"], 16)
        state_after_sbox = 0
        for j, sb in enumerate(entry["sboxes"]):
            din = int(sb["din"])
            dout = int(sb["dout"])
            if ((state_in >> (4 * j)) & 0xF) != din:
                return {"ok": False, "message": f"round {entry['round']} sbox {j}: input mismatch"}
            count = DDT[din][dout]
            if count == 0:
                return {"ok": False, "message": f"round {entry['round']} sbox {j}: zero-probability transition"}
            if din:
                active += 1
            log2_prob += math.log2(count / 16.0)
            state_after_sbox |= dout << (4 * j)
        if state_after_sbox != int(entry["after_sbox"], 16):
            return {"ok": False, "message": f"round {entry['round']}: after_sbox mismatch"}
        if p_layer(state_after_sbox) != int(entry["after_p"], 16):
            return {"ok": False, "message": f"round {entry['round']}: pLayer mismatch"}
        if prev_after_p is not None and state_in != prev_after_p:
            return {"ok": False, "message": f"round {entry['round']}: round boundary mismatch"}
        prev_after_p = int(entry["after_p"], 16)
    return {"ok": True, "probability_log2": round(log2_prob, 6), "active_sboxes": active}


def sbox_properties() -> Dict[str, Any]:
    """Compute basic S-box properties used by the knowledge base."""
    # Difference distribution table based metrics.
    du = differential_uniformity()
    # Linear approximation table.
    lat = [[0] * 16 for _ in range(16)]
    for a in range(16):
        for b in range(16):
            total = 0
            for x in range(16):
                # parity of (a & x) xor (b & S(x))
                total += 1 if ((a & x).bit_count() ^ (b & SBOX[x]).bit_count()) % 2 == 0 else -1
            lat[a][b] = total
    max_lat = max(abs(lat[a][b]) for a in range(16) for b in range(16) if (a, b) != (0, 0))
    # Algebraic degree via ANF (small table, brute force).
    return {
        "differential_uniformity": du,
        "max_linear_bias": max_lat / 16.0,
        "nonlinearity": 8 - max_lat // 2,
    }
