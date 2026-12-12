"""Heuristic DES differential trail search.

The Feistel round is ``(L,R) -> (R, L ^ F(R))``.  F uses the standard DES
expansion E, eight 6-bit S-boxes, and P.  The S-box DDT and F output
distribution are computed exactly; the trail search is a beam search, so
results are labelled heuristic.  IP/FP are applied only when converting
endpoints back to plaintext/ciphertext space.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Standard DES tables (pyDes, MIT licence; also in FIPS 46-3).
E = [
    31, 0, 1, 2, 3, 4, 3, 4, 5, 6, 7, 8, 7, 8, 9, 10, 11, 12,
    11, 12, 13, 14, 15, 16, 15, 16, 17, 18, 19, 20, 19, 20, 21, 22, 23, 24,
    23, 24, 25, 26, 27, 28, 27, 28, 29, 30, 31, 0,
]
P = [
    15, 6, 19, 20, 28, 11, 27, 16, 0, 14, 22, 25, 4, 17, 30, 9,
    1, 7, 23, 13, 31, 26, 2, 8, 18, 12, 29, 5, 21, 10, 3, 24,
]
IP = [
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
    56, 48, 40, 32, 24, 16, 8, 0, 58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
]
FP = [
    39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25, 32, 0, 40, 8, 48, 16, 56, 24,
]
SBOX = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]

DDT = []
for table in SBOX:
    counts = [[0] * 16 for _ in range(64)]
    for x in range(64):
        for din in range(64):
            counts[din][table[x] ^ table[x ^ din]] += 1
    DDT.append(counts)


def _bit(value: int, idx: int) -> int:
    return (value >> (31 - idx)) & 1


def _permute(value: int, table: Sequence[int], bits: int) -> int:
    out = 0
    for i, source in enumerate(table):
        if (value >> (bits - 1 - source)) & 1:
            out |= 1 << (bits - 1 - i)
    return out


def _expand(r: int) -> List[int]:
    bits = [_bit(r, E[i]) for i in range(48)]
    return [
        (bits[6 * j] << 5) | (bits[6 * j + 1] << 4) | (bits[6 * j + 2] << 3)
        | (bits[6 * j + 3] << 2) | (bits[6 * j + 4] << 1) | bits[6 * j + 5]
        for j in range(8)
    ]


_F_CACHE: Dict[int, List[Tuple[int, float]]] = {}


def f_candidates(r_diff: int, keep: int = 80) -> List[Tuple[int, float]]:
    r_diff &= 0xFFFFFFFF
    if r_diff in _F_CACHE:
        return _F_CACHE[r_diff][:keep]
    parts = _expand(r_diff)
    # Beam over the eight S-boxes: partial 32-bit output difference.
    states: List[Tuple[int, float]] = [(0, 1.0)]
    for j, part in enumerate(parts):
        nxt: List[Tuple[int, float]] = []
        for out, p in states:
            for dout in range(16):
                count = DDT[j][part][dout]
                if count:
                    nxt.append((out | (dout << (4 * (7 - j))), p * count / 64.0))
        nxt.sort(key=lambda item: item[1], reverse=True)
        states = nxt[: max(keep * 2, 32)]
    result = []
    for raw, p in states:
        # raw is the 32-bit concatenation of S-box outputs (MSB-first).
        fout = _permute(raw, P, 32)
        result.append((fout, p))
    result.sort(key=lambda item: item[1], reverse=True)
    _F_CACHE[r_diff] = result
    return result[:keep]


@dataclass
class DesTrail:
    rounds: int
    trail: List[Dict[str, Any]]
    probability_log2: float
    input_diff: str
    output_diff: str
    internal_input: str
    internal_output: str
    seconds: float
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": "des",
            "method": "differential",
            "status": "heuristic",
            "rounds": self.rounds,
            "probability_log2": round(self.probability_log2, 6),
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "internal_input": self.internal_input,
            "internal_output": self.internal_output,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.seconds, 3),
            "heuristic": True,
            "verification": self.verification,
            "verified": self.verified,
        }


def search(rounds: int, beam_width: int = 20, candidates: int = 12,
           seed: int = 0) -> DesTrail:
    t0 = time.time()
    rng = random.Random(seed)
    starts = [(1, 0), (0, 1), (3, 0), (0, 3), (0x40, 0), (0, 0x40)]
    states = [(0.0, left, right, []) for left, right in starts]
    for r in range(1, rounds + 1):
        nxt = []
        for logp, left, right, trail in states:
            for fout, p in f_candidates(right, keep=candidates):
                if p <= 0:
                    continue
                new_left, new_right = right, left ^ fout
                entry = {
                    "round": r,
                    "left_in": f"{left:08x}",
                    "right_in": f"{right:08x}",
                    "f_out": f"{fout:08x}",
                    "left_out": f"{new_left:08x}",
                    "right_out": f"{new_right:08x}",
                    "probability_log2": round(math.log2(p), 6),
                }
                nxt.append((logp + math.log2(p), new_left, new_right, trail + [entry]))
        if not nxt:
            break
        nxt.sort(key=lambda item: item[0], reverse=True)
        states = nxt[:beam_width]
    if not states:
        raise RuntimeError("no DES differential trail found")
    logp, left, right, trail = states[0]
    internal_in = (int(trail[0]["left_in"], 16) << 32) | int(trail[0]["right_in"], 16)
    internal_out = (int(trail[-1]["right_out"], 16) << 32) | int(trail[-1]["left_out"], 16)
    result = DesTrail(
        rounds=rounds,
        trail=trail,
        probability_log2=logp,
        input_diff=f"{_permute(internal_in, FP, 64):016x}",
        output_diff=f"{_permute(internal_out, FP, 64):016x}",
        internal_input=f"{internal_in:016x}",
        internal_output=f"{internal_out:016x}",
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
    prev: Optional[Tuple[int, int]] = None
    for entry in trail:
        left = int(entry["left_in"], 16)
        right = int(entry["right_in"], 16)
        if prev is not None and (left, right) != prev:
            return {"ok": False, "message": f"round {entry['round']}: boundary mismatch"}
        fout = int(entry["f_out"], 16)
        p = next((prob for cand, prob in f_candidates(right, keep=1 << 16) if cand == fout), 0.0)
        if p <= 0:
            return {"ok": False, "message": f"round {entry['round']}: zero F probability"}
        expected_left, expected_right = right, left ^ fout
        if (int(entry["left_out"], 16), int(entry["right_out"], 16)) != (expected_left, expected_right):
            return {"ok": False, "message": f"round {entry['round']}: round mismatch"}
        total += math.log2(p)
        prev = (expected_left, expected_right)
    return {"ok": True, "probability_log2": round(total, 6), "rounds": len(trail)}
