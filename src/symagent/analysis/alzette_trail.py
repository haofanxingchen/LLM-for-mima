"""Alzette ARX-box differential trail search.

Alzette is a 64-bit ARX box (four rounds) parameterised by a 32-bit constant.
XOR differences through the constant addition cancel; each round has one
modular addition between two state words, so the exact carry-DP applies.  The
trail search is a beam search and is labelled heuristic.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import arx

MASK32 = 0xFFFFFFFF
ROTS: Tuple[Tuple[int, int], ...] = ((31, 24), (17, 17), (0, 31), (24, 16))


def _ror(value: int, amount: int) -> int:
    if amount == 0:
        return value & MASK32
    return ((value >> amount) | (value << (32 - amount))) & MASK32


def _candidates(dx: int, dy: int, rng: random.Random, keep: int = 8,
                rotate_y: int = 31) -> List[Tuple[int, float]]:
    """Return (dx_out, prob) candidates for x + ror(y, rotate_y)."""
    dy_rot = _ror(dy, rotate_y)
    base = (dx ^ dy_rot) & MASK32
    raw = {0, dx, dy_rot, base, (dx + dy_rot) & MASK32, (dx - dy_rot) & MASK32}
    for _ in range(max(8, keep * 2)):
        raw.add((base ^ (1 << rng.randrange(32))) & MASK32)
    out = []
    for dz in raw:
        p = arx.add_diff_prob(dx, dy_rot, dz, 32)
        if p > 0:
            out.append((dz, p))
    out.sort(key=lambda item: item[1], reverse=True)
    return out[:keep]


@dataclass
class AlzetteTrail:
    rounds: int
    trail: List[Dict[str, Any]]
    probability_log2: float
    input_diff: str
    output_diff: str
    seconds: float
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": "alzette",
            "method": "differential",
            "status": "heuristic",
            "rounds": self.rounds,
            "probability_log2": round(self.probability_log2, 6),
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.seconds, 3),
            "heuristic": True,
            "verification": self.verification,
            "verified": self.verified,
        }


def search(rounds: int = 4, beam_width: int = 20, candidates: int = 8,
           seed: int = 0) -> AlzetteTrail:
    t0 = time.time()
    rng = random.Random(seed)
    starts = [(1, 0), (0, 1), (3, 0), (0, 3), (0x40, 0), (0, 0x40)]
    states = [(0.0, dx, dy, []) for dx, dy in starts]
    for r in range(1, rounds + 1):
        rot_y, rot_x = ROTS[(r - 1) % len(ROTS)]
        nxt = []
        for logp, dx, dy, trail in states:
            for dz, p in _candidates(dx, dy, rng, candidates, rotate_y=rot_y):
                new_dx = dz
                new_dy = dy ^ _ror(dz, rot_x)
                entry = {
                    "round": r,
                    "in": f"{dx:08x}{dy:08x}",
                    "out": f"{new_dx:08x}{new_dy:08x}",
                    "probability_log2": round(math.log2(p), 6),
                }
                nxt.append((logp + math.log2(p), new_dx, new_dy, trail + [entry]))
        if not nxt:
            break
        nxt.sort(key=lambda item: item[0], reverse=True)
        states = nxt[:beam_width]
    if not states:
        raise RuntimeError("no Alzette differential trail found")
    logp, dx, dy, trail = states[0]
    result = AlzetteTrail(
        rounds=rounds,
        trail=trail,
        probability_log2=logp,
        input_diff=trail[0]["in"],
        output_diff=trail[-1]["out"],
        seconds=time.time() - t0,
    )
    verification = verify_trail(trail, rounds)
    result.verification = verification
    result.verified = bool(verification.get("ok"))
    return result


def verify_trail(trail: List[Dict[str, Any]], rounds: Optional[int] = None) -> Dict[str, Any]:
    if not trail:
        return {"ok": False, "message": "empty trail"}
    expected = rounds if rounds is not None else len(trail)
    if len(trail) != expected:
        return {"ok": False, "message": "trail length does not match rounds"}
    total = 0.0
    prev = None
    for idx, entry in enumerate(trail):
        round_no = int(entry.get("round", idx + 1))
        rot_y, rot_x = ROTS[(round_no - 1) % len(ROTS)]
        dx = int(entry["in"][:8], 16)
        dy = int(entry["in"][8:], 16)
        if prev is not None and (dx, dy) != prev:
            return {"ok": False, "message": f"round {round_no}: boundary mismatch"}
        ndx = int(entry["out"][:8], 16)
        ndy = int(entry["out"][8:], 16)
        p = arx.add_diff_prob(dx, _ror(dy, rot_y), ndx, 32)
        if p <= 0:
            return {"ok": False, "message": f"round {round_no}: zero probability"}
        expected_dy = dy ^ _ror(ndx, rot_x)
        if expected_dy != ndy:
            return {"ok": False, "message": f"round {round_no}: output mismatch"}
        total += math.log2(p)
        prev = (ndx, ndy)
    return {"ok": True, "probability_log2": round(total, 6), "rounds": len(trail)}
