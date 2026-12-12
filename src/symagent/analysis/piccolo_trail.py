"""Heuristic Piccolo differential trail search.

Piccolo's round applies a 16-bit F function to the top two bytes of each
32-bit half, XORs the result back, and then applies an 8-byte RP permutation.
F is small enough to evaluate its exact differential distribution on demand
(2^16 input pairs per queried input difference); the trail search is a beam
search over byte differences, so it is labelled heuristic.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..ciphers.piccolo import _RP_MAP, _f

_CACHE: Dict[int, List[Tuple[int, float]]] = {}


def f_ddt(din: int, keep: int = 6) -> List[Tuple[int, float]]:
    """Exact F differential row for a 16-bit input difference."""
    din &= 0xFFFF
    if din in _CACHE:
        return _CACHE[din][:keep]
    counts: Dict[int, int] = {}
    for x in range(1 << 16):
        a = _f(bytes(((x >> 8) & 0xFF, x & 0xFF)))
        b = _f(bytes((((x ^ din) >> 8) & 0xFF, (x ^ din) & 0xFF)))
        dout = ((a[0] ^ b[0]) << 8) | (a[1] ^ b[1])
        counts[dout] = counts.get(dout, 0) + 1
    total = 1 << 16
    row = sorted(((dout, count / total) for dout, count in counts.items()),
                 key=lambda item: item[1], reverse=True)
    _CACHE[din] = row
    return row[:keep]


def _rp(diff: Sequence[int]) -> Tuple[int, ...]:
    return tuple(diff[_RP_MAP[i]] for i in range(8))


def piccolo_round(diff: Sequence[int], d0: int, d1: int) -> Tuple[Tuple[int, ...], float]:
    state = list(diff)
    p0 = 0.0
    p1 = 0.0
    for dout, prob in f_ddt((diff[0] << 8) | diff[1], keep=64):
        if dout == d0:
            p0 = prob
            break
    for dout, prob in f_ddt((diff[4] << 8) | diff[5], keep=64):
        if dout == d1:
            p1 = prob
            break
    if p0 <= 0 or p1 <= 0:
        return tuple([0] * 8), 0.0
    state[0] ^= (d0 >> 8) & 0xFF
    state[1] ^= d0 & 0xFF
    state[4] ^= (d1 >> 8) & 0xFF
    state[5] ^= d1 & 0xFF
    return _rp(state), p0 * p1


@dataclass
class PiccoloTrail:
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
            "cipher": "piccolo",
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


def search(rounds: int, beam_width: int = 12, candidates: int = 4,
           seed: int = 0, max_f_queries: int = 64) -> PiccoloTrail:
    t0 = time.time()
    rng = random.Random(seed)
    starts = []
    for i in range(8):
        state = [0] * 8
        state[i] = 1
        starts.append(tuple(state))
        state[i] = 0x3
        starts.append(tuple(state))
    states = [(0.0, start, []) for start in starts]
    queries = 0
    for r in range(1, rounds + 1):
        nxt = []
        for logp, diff, trail in states:
            din0 = (diff[0] << 8) | diff[1]
            din1 = (diff[4] << 8) | diff[5]
            c0 = f_ddt(din0, keep=candidates)
            c1 = f_ddt(din1, keep=candidates)
            queries += 2
            for dout0, p0 in c0:
                for dout1, p1 in c1:
                    new, p = piccolo_round(diff, dout0, dout1)
                    if p <= 0:
                        continue
                    entry = {
                        "round": r,
                        "in": f"{sum(b << (8 * (7 - i)) for i, b in enumerate(diff)):016x}",
                        "out": f"{sum(b << (8 * (7 - i)) for i, b in enumerate(new)):016x}",
                        "din0": f"{din0:04x}",
                        "dout0": f"{dout0:04x}",
                        "din1": f"{din1:04x}",
                        "dout1": f"{dout1:04x}",
                        "probability_log2": round(math.log2(p), 6),
                    }
                    nxt.append((logp + math.log2(p), new, trail + [entry]))
            if queries > max_f_queries:
                break
        if not nxt or queries > max_f_queries:
            break
        nxt.sort(key=lambda item: item[0], reverse=True)
        states = nxt[:beam_width]
    if not states:
        raise RuntimeError("no Piccolo differential trail found")
    logp, diff, trail = states[0]
    result = PiccoloTrail(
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
    prev: Optional[str] = None
    for entry in trail:
        if prev is not None and entry["in"] != prev:
            return {"ok": False, "message": f"round {entry.get('round')}: boundary mismatch"}
        state = bytes.fromhex(entry["in"])
        din0 = int(entry["din0"], 16)
        din1 = int(entry["din1"], 16)
        if ((state[0] << 8) | state[1]) != din0 or ((state[4] << 8) | state[5]) != din1:
            return {"ok": False, "message": f"round {entry.get('round')}: F input mismatch"}
        p0 = next((p for d, p in f_ddt(din0, keep=1 << 16) if d == int(entry["dout0"], 16)), 0.0)
        p1 = next((p for d, p in f_ddt(din1, keep=1 << 16) if d == int(entry["dout1"], 16)), 0.0)
        if p0 <= 0 or p1 <= 0:
            return {"ok": False, "message": f"round {entry.get('round')}: zero F probability"}
        new, _ = piccolo_round(state, int(entry["dout0"], 16), int(entry["dout1"], 16))
        if "".join(f"{b:02x}" for b in new) != entry["out"]:
            return {"ok": False, "message": f"round {entry.get('round')}: output mismatch"}
        total += math.log2(p0) + math.log2(p1)
        prev = entry["out"]
    return {"ok": True, "probability_log2": round(total, 6), "rounds": len(trail)}
