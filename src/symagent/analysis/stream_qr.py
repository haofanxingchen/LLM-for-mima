"""ChaCha/Salsa quarter-round differential trail search.

Both quarter-rounds are ARX: four modular additions, XORs and rotations.
The exact modular-addition differential probability is used; the sequential
choice of addition-output differences is a beam search.  This models one
quarter-round (a structural component), not the full stream cipher.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence, Tuple

from . import arx

MASK32 = 0xFFFFFFFF


def _rol(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (32 - amount))) & MASK32


def _add_candidates(dx: int, dy: int, rng: random.Random, keep: int = 6) -> List[Tuple[int, float]]:
    base = (dx ^ dy) & MASK32
    raw = {0, dx, dy, base, (dx + dy) & MASK32, (dx - dy) & MASK32}
    for _ in range(max(8, keep * 2)):
        raw.add((base ^ (1 << rng.randrange(32))) & MASK32)
    out = []
    for dz in raw:
        p = arx.add_diff_prob(dx, dy, dz, 32)
        if p > 0:
            out.append((dz, p))
    out.sort(key=lambda item: item[1], reverse=True)
    return out[:keep]


@dataclass
class QrTrail:
    cipher: str
    trail: List[Dict[str, Any]]
    probability_log2: float
    input_diff: str
    output_diff: str
    seconds: float
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "differential",
            "kind": "quarter-round-characteristic",
            "status": "heuristic",
            "rounds": 1,
            "model_boundary": "one quarter-round; not the full stream cipher",
            "probability_log2": round(self.probability_log2, 6),
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.seconds, 3),
            "verification": self.verification,
            "verified": self.verified,
        }


def _step_chacha(state: Sequence[int], out: int, step: int) -> Tuple[int, ...]:
    a, b, c, d = state
    if step == 0:
        a = out
        d = _rol(d ^ a, 16)
    elif step == 1:
        c = out
        b = _rol(b ^ c, 12)
    elif step == 2:
        a = out
        d = _rol(d ^ a, 8)
    else:
        c = out
        b = _rol(b ^ c, 7)
    return (a, b, c, d)


def _step_salsa(state: Sequence[int], out: int, step: int) -> Tuple[int, ...]:
    a, b, c, d = state
    if step == 0:
        b ^= _rol(out, 7)
    elif step == 1:
        c ^= _rol(out, 9)
    elif step == 2:
        d ^= _rol(out, 13)
    else:
        a ^= _rol(out, 18)
    return (a, b, c, d)


def search(cipher: str, beam_width: int = 20, candidates: int = 6,
           seed: int = 0) -> QrTrail:
    kind = cipher.lower()
    if kind not in ("chacha20", "salsa20"):
        raise ValueError("quarter-round model supports chacha20/salsa20")
    t0 = time.time()
    rng = random.Random(seed)
    starts = [(1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1),
              (3, 0, 0, 0), (0, 0, 0, 3)]
    states = [(0.0, start, []) for start in starts]
    for step in range(4):
        nxt = []
        for logp, state, trail in states:
            a, b, c, d = state
            if kind == "chacha20":
                dx, dy = (a, b) if step in (0, 2) else (c, d)
            else:
                dx, dy = ((a, d) if step == 0 else (b, a) if step == 1
                          else (c, b) if step == 2 else (d, c))
            for out, p in _add_candidates(dx, dy, rng, candidates):
                new = (_step_chacha(state, out, step) if kind == "chacha20"
                       else _step_salsa(state, out, step))
                entry = {
                    "step": step + 1,
                    "in": "".join(f"{x:08x}" for x in state),
                    "out": "".join(f"{x:08x}" for x in new),
                    "add_out": f"{out:08x}",
                    "probability_log2": round(math.log2(p), 6),
                }
                nxt.append((logp + math.log2(p), new, trail + [entry]))
        if not nxt:
            break
        nxt.sort(key=lambda item: item[0], reverse=True)
        states = nxt[:beam_width]
    if not states:
        raise RuntimeError("no quarter-round trail found")
    logp, state, trail = states[0]
    result = QrTrail(
        cipher=kind,
        trail=trail,
        probability_log2=logp,
        input_diff=trail[0]["in"],
        output_diff=trail[-1]["out"],
        seconds=time.time() - t0,
    )
    verification = verify_trail(kind, trail)
    result.verification = verification
    result.verified = bool(verification.get("ok"))
    return result


def verify_trail(cipher: str, trail: List[Dict[str, Any]]) -> Dict[str, Any]:
    if len(trail) != 4:
        return {"ok": False, "message": "quarter-round needs 4 steps"}
    total = 0.0
    prev = None
    for entry in trail:
        state = tuple(int(entry["in"][i:i + 8], 16) for i in range(0, 32, 8))
        out = int(entry["add_out"], 16)
        step = int(entry["step"]) - 1
        a, b, c, d = state
        if cipher == "chacha20":
            dx, dy = (a, b) if step in (0, 2) else (c, d)
            expected = _step_chacha(state, out, step)
        else:
            dx, dy = ((a, d) if step == 0 else (b, a) if step == 1
                      else (c, b) if step == 2 else (d, c))
            expected = _step_salsa(state, out, step)
        p = arx.add_diff_prob(dx, dy, out, 32)
        if p <= 0:
            return {"ok": False, "message": f"step {step}: zero probability"}
        if "".join(f"{x:08x}" for x in expected) != entry["out"]:
            return {"ok": False, "message": f"step {step}: output mismatch"}
        total += math.log2(p)
        prev = expected
    return {"ok": True, "probability_log2": round(total, 6), "steps": 4}
