"""ARX differential probability and heuristic SPECK trail search.

The modular-addition probability is computed exactly with a bit-level carry DP
(equivalent to the Lipmaa-Moriai algorithm).  The SPECK trail search is a
stochastic beam search; it is a usable baseline, not an optimality proof.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


def ror(x: int, n: int, w: int) -> int:
    return ((x >> n) | (x << (w - n))) & ((1 << w) - 1)


def rol(x: int, n: int, w: int) -> int:
    return ((x << n) | (x >> (w - n))) & ((1 << w) - 1)


def add_diff_prob(alpha: int, beta: int, gamma: int, word_bits: int) -> float:
    """Exact probability that (x, x^alpha) + (y, y^beta) differs by gamma.

    The DP tracks the two carry bits (p for x+y, q for x^alpha + y^beta).
    At the end both additions are modulo 2^n, so all final carry states are
    summed.
    """
    dp: Dict[Tuple[int, int], int] = {(0, 0): 1}
    for i in range(word_bits):
        a = (alpha >> i) & 1
        b = (beta >> i) & 1
        g = (gamma >> i) & 1
        nxt: Dict[Tuple[int, int], int] = {}
        for (p, q), count in dp.items():
            for xi in (0, 1):
                for yi in (0, 1):
                    s = xi + yi + p
                    s2 = (xi ^ a) + (yi ^ b) + q
                    if ((s ^ s2) & 1) != g:
                        continue
                    key = (s >> 1, s2 >> 1)
                    nxt[key] = nxt.get(key, 0) + count
        dp = nxt
        if not dp:
            return 0.0
    total = sum(dp.values())
    return total / float(1 << (2 * word_bits))


def add_diff_weight(alpha: int, beta: int, gamma: int, word_bits: int) -> Optional[float]:
    p = add_diff_prob(alpha, beta, gamma, word_bits)
    if p <= 0:
        return None
    return -math.log2(p)


def speck_round_diffs(dx: int, dy: int, dx_out: int, alpha: int, beta: int, word_bits: int) -> Tuple[float, Tuple[int, int]]:
    """One SPECK round on XOR differences.

    x' = (ROR(x, alpha) + y) ^ k
    y' = ROL(y, beta) ^ x'
    Returns (probability, (dx_out, dy_out)).
    """
    u = ror(dx, alpha, word_bits)
    p = add_diff_prob(u, dy, dx_out, word_bits)
    dy_out = rol(dy, beta, word_bits) ^ dx_out
    return p, (dx_out & ((1 << word_bits) - 1), dy_out)


@dataclass
class SpeckTrail:
    word_bits: int
    rounds: int
    trail: List[Dict[str, Any]]
    probability_log2: float
    input_diff: str
    output_diff: str
    seconds: float
    heuristic: bool = True

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": "speck",
            "word_bits": self.word_bits,
            "rounds": self.rounds,
            "status": "heuristic",
            "probability_log2": round(self.probability_log2, 6),
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.seconds, 3),
            "heuristic": self.heuristic,
        }


def _random_low_weight(w: int, rng: random.Random, max_bits: int = 3) -> int:
    k = rng.randint(1, max_bits)
    val = 0
    for _ in range(k):
        val |= 1 << rng.randrange(w)
    return val


def _candidate_dx_out(dx: int, dy: int, alpha: int, w: int,
                      rng: random.Random, count: int) -> List[int]:
    u = ror(dx, alpha, w)
    base = u ^ dy
    candidates = {0, dx, base, (u + dy) & ((1 << w) - 1), (u - dy) & ((1 << w) - 1)}
    # Flip 1-3 bits around the "carry-free" output difference; this is where
    # most non-zero addition transitions live.
    for _ in range(max(8, count // 4)):
        candidates.add(base ^ _random_low_weight(w, rng, 3))
    while len(candidates) < count:
        if rng.random() < 0.7:
            candidates.add(base ^ _random_low_weight(w, rng, 3))
        else:
            candidates.add(rng.getrandbits(w))
    return list(candidates)


def beam_search_speck(variant: str, rounds: int, beam_width: int = 20,
                      candidates: int = 80, seed: int = 0,
                      initial: Optional[Tuple[int, int]] = None) -> SpeckTrail:
    """Heuristic beam search for SPECK differential trails.

    This is intentionally labelled heuristic: it samples output differences
    and keeps the best beam.  It is useful as a baseline / seed generator for
    later exact SAT/MILP models.
    """
    t0 = time.time()
    block_bits, _ = _parse_variant(variant)
    w = block_bits // 2
    alpha, beta = (7, 2) if w == 16 else (8, 3)
    mask = (1 << w) - 1
    rng = random.Random(seed)

    if initial is None:
        starts = [(1, 0), (0, 1), (3, 0), (0, 3), (0x40, 0), (0, 0x40)]
        states = []
        for dx, dy in starts:
            states.append((0.0, dx & mask, dy & mask, []))
    else:
        dx, dy = initial
        states = [(0.0, dx & mask, dy & mask, [])]

    for r in range(1, rounds + 1):
        next_states = []
        for logp, dx, dy, trail in states:
            for dx_out in _candidate_dx_out(dx, dy, alpha, w, rng, candidates):
                p, (dxn, dyn) = speck_round_diffs(dx, dy, dx_out, alpha, beta, w)
                if p <= 0:
                    continue
                new_logp = logp + math.log2(p)
                entry = {
                    "round": r,
                    "dx_in": f"{dx:0{w // 4}x}",
                    "dy_in": f"{dy:0{w // 4}x}",
                    "dx_out": f"{dxn:0{w // 4}x}",
                    "dy_out": f"{dyn:0{w // 4}x}",
                    "probability_log2": round(math.log2(p), 6),
                }
                next_states.append((new_logp, dxn, dyn, trail + [entry]))
        if not next_states:
            break
        next_states.sort(key=lambda x: x[0], reverse=True)
        states = next_states[:beam_width]

    if not states:
        raise RuntimeError("no non-zero-probability SPECK trail found")
    logp, dx, dy, trail = states[0]
    first = trail[0]
    return SpeckTrail(
        word_bits=w,
        rounds=rounds,
        trail=trail,
        probability_log2=logp,
        input_diff=f"{int(first['dx_in'], 16):0{w // 4}x}{int(first['dy_in'], 16):0{w // 4}x}",
        output_diff=f"{int(trail[-1]['dx_out'], 16):0{w // 4}x}{int(trail[-1]['dy_out'], 16):0{w // 4}x}",
        seconds=time.time() - t0,
        heuristic=True,
    )


def verify_speck_trail(trail: List[Dict[str, Any]], word_bits: int) -> Dict[str, Any]:
    """Recompute probabilities and round consistency of a SPECK trail."""
    w = word_bits
    alpha, beta = (7, 2) if w == 16 else (8, 3)
    total = 0.0
    prev_out: Optional[Tuple[int, int]] = None
    for entry in trail:
        dx = int(entry["dx_in"], 16)
        dy = int(entry["dy_in"], 16)
        dx_out = int(entry["dx_out"], 16)
        dy_out = int(entry["dy_out"], 16)
        if prev_out is not None and (dx, dy) != prev_out:
            return {"ok": False, "message": f"round {entry['round']}: boundary mismatch"}
        p, (dxn, dyn) = speck_round_diffs(dx, dy, dx_out, alpha, beta, w)
        if p <= 0:
            return {"ok": False, "message": f"round {entry['round']}: zero probability"}
        total += math.log2(p)
        if (dxn, dyn) != (dx_out, dy_out):
            return {"ok": False, "message": f"round {entry['round']}: output mismatch"}
        prev_out = (dx_out, dy_out)
    return {"ok": True, "probability_log2": round(total, 6), "rounds": len(trail)}


def _parse_variant(variant: str) -> Tuple[int, int]:
    import re

    m = re.search(r"SPECK(\d+)/(\d+)", variant.replace(" ", ""), re.I)
    if not m:
        raise ValueError(f"cannot parse SPECK variant: {variant}")
    return int(m.group(1)), int(m.group(2))
