"""Heuristic differential trail search for LEA, CHAM and SPARX.

All three ciphers are ARX designs.  The modular-addition probability is exact
(the same carry DP as ``analysis.arx``); the trail search itself is a beam
search over word differences, so results are labelled ``heuristic``.  The
verifier recomputes every round and every addition probability independently.
"""

from __future__ import annotations

import itertools
import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import arx

MASK32 = 0xFFFFFFFF
MASK16 = 0xFFFF


def _rol(x: int, n: int, bits: int) -> int:
    n %= bits
    mask = (1 << bits) - 1
    return ((x << n) | (x >> (bits - n))) & mask


def _ror(x: int, n: int, bits: int) -> int:
    n %= bits
    mask = (1 << bits) - 1
    return ((x >> n) | (x << (bits - n))) & mask


def _add_candidates(dx: int, dy: int, bits: int, rng: random.Random,
                    count: int = 5) -> List[Tuple[int, float]]:
    mask = (1 << bits) - 1
    base = (dx ^ dy) & mask
    raw = {0, dx & mask, base, (dx + dy) & mask, (dx - dy) & mask}
    for _ in range(max(8, count * 2)):
        raw.add(base ^ rng.getrandbits(bits) & rng.getrandbits(bits))
        raw.add((base ^ (1 << rng.randrange(bits))) & mask)
    out: List[Tuple[int, float]] = []
    for dz in raw:
        p = arx.add_diff_prob(dx, dy, dz, bits)
        if p > 0:
            out.append((dz, p))
    out.sort(key=lambda item: item[1], reverse=True)
    return out[:count]


@dataclass
class ArxTrail:
    cipher: str
    rounds: int
    trail: List[Dict[str, Any]]
    probability_log2: float
    input_diff: str
    output_diff: str
    seconds: float
    word_bits: int
    words: int
    heuristic: bool = True
    verification: Dict[str, Any] = field(default_factory=dict)
    verified: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "differential",
            "status": "heuristic",
            "rounds": self.rounds,
            "word_bits": self.word_bits,
            "words": self.words,
            "probability_log2": round(self.probability_log2, 6),
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "trail": self.trail,
            "seconds": round(self.seconds, 3),
            "solve_seconds": round(self.seconds, 3),
            "heuristic": self.heuristic,
            "verification": self.verification,
            "verified": self.verified,
        }


def _start_states(words: int, bits: int) -> List[Tuple[int, ...]]:
    mask = (1 << bits) - 1
    starts = []
    for i in range(words):
        state = [0] * words
        state[i] = 1
        starts.append(tuple(state))
        state = [0] * words
        state[i] = 0x3
        starts.append(tuple(state))
    return starts


def _finish(cipher: str, rounds: int, states, bits: int, words: int,
            seconds: float, verifier) -> ArxTrail:
    logp, diff, trail = states[0]
    width = bits // 4
    input_diff = "".join(f"{word:0{width}x}" for word in trail[0]["in"])
    output_diff = "".join(f"{word:0{width}x}" for word in trail[-1]["out"])
    result = ArxTrail(
        cipher=cipher,
        rounds=rounds,
        trail=trail,
        probability_log2=logp,
        input_diff=input_diff,
        output_diff=output_diff,
        seconds=seconds,
        word_bits=bits,
        words=words,
    )
    verification = verifier(trail, bits, words)
    result.verification = verification
    result.verified = bool(verification.get("ok"))
    return result


# ---------------------------------------------------------------------------
# LEA
# ---------------------------------------------------------------------------

def lea_round_diffs(words: Sequence[int], outs: Sequence[int]) -> Tuple[Tuple[int, ...], float]:
    a, b, c, d = words
    p = 1.0
    vals = []
    for x, y, out in ((a, b, outs[0]), (b, c, outs[1]), (c, d, outs[2])):
        p *= arx.add_diff_prob(x, y, out, 32)
        if p <= 0:
            return (0, 0, 0, 0), 0.0
        vals.append(out)
    return (
        _rol(vals[0], 9, 32),
        _ror(vals[1], 5, 32),
        _ror(vals[2], 3, 32),
        a,
    ), p


def search_lea(rounds: int, beam_width: int = 16, candidates: int = 5,
               seed: int = 0) -> ArxTrail:
    t0 = time.time()
    rng = random.Random(seed)
    states = [(0.0, start, []) for start in _start_states(4, 32)]
    for r in range(1, rounds + 1):
        nxt = []
        for logp, diff, trail in states:
            c0 = _add_candidates(diff[0], diff[1], 32, rng, candidates)
            c1 = _add_candidates(diff[1], diff[2], 32, rng, candidates)
            c2 = _add_candidates(diff[2], diff[3], 32, rng, candidates)
            for (o0, p0), (o1, p1), (o2, p2) in itertools.product(c0, c1, c2):
                p = p0 * p1 * p2
                new, p2round = lea_round_diffs(diff, (o0, o1, o2))
                if p2round <= 0:
                    continue
                entry = {
                    "round": r,
                    "in": tuple(diff),
                    "out": tuple(new),
                    "probability_log2": round(math.log2(p2round), 6),
                }
                nxt.append((logp + math.log2(p2round), new, trail + [entry]))
        if not nxt:
            break
        nxt.sort(key=lambda item: item[0], reverse=True)
        states = nxt[:beam_width]
    if not states:
        raise RuntimeError("no LEA differential trail found")
    return _finish("lea", rounds, states, 32, 4, time.time() - t0, verify_lea_trail)


def verify_lea_trail(trail: List[Dict[str, Any]], bits: int = 32,
                     words: int = 4) -> Dict[str, Any]:
    total = 0.0
    prev: Optional[Tuple[int, ...]] = None
    for entry in trail:
        d_in = tuple(int(x) for x in entry["in"])
        d_out = tuple(int(x) for x in entry["out"])
        if prev is not None and d_in != prev:
            return {"ok": False, "message": f"round {entry['round']}: boundary mismatch"}
        # Recover the three addition outputs from the recorded round output.
        # new = (rol(o0,9), ror(o1,5), ror(o2,3), d_in[0])
        o0 = _ror(d_out[0], 9, 32)
        o1 = _rol(d_out[1], 5, 32)
        o2 = _rol(d_out[2], 3, 32)
        p = (
            arx.add_diff_prob(d_in[0], d_in[1], o0, 32)
            * arx.add_diff_prob(d_in[1], d_in[2], o1, 32)
            * arx.add_diff_prob(d_in[2], d_in[3], o2, 32)
        )
        if p <= 0:
            return {"ok": False, "message": f"round {entry['round']}: zero probability"}
        expected = (_rol(o0, 9, 32), _ror(o1, 5, 32), _ror(o2, 3, 32), d_in[0])
        if expected != d_out:
            return {"ok": False, "message": f"round {entry['round']}: output mismatch"}
        total += math.log2(p)
        prev = d_out
    return {"ok": True, "probability_log2": round(total, 6), "rounds": len(trail)}


# ---------------------------------------------------------------------------
# CHAM
# ---------------------------------------------------------------------------

def cham_round_diffs(words: Sequence[int], out: int, round_index: int,
                     bits: int = 32) -> Tuple[Tuple[int, ...], float]:
    d0, d1, d2, d3 = words
    rot = 8 if round_index % 2 == 0 else 1
    add_rot = 1 if round_index % 2 == 0 else 8
    p = arx.add_diff_prob(d0, _rol(d1, add_rot, bits), out, bits)
    if p <= 0:
        return (0, 0, 0, 0), 0.0
    return (d1, d2, d3, _rol(out, rot, bits)), p


def search_cham(rounds: int, bits: int = 32, beam_width: int = 20,
                candidates: int = 8, seed: int = 0) -> ArxTrail:
    t0 = time.time()
    rng = random.Random(seed)
    states = [(0.0, start, []) for start in _start_states(4, bits)]
    for r in range(1, rounds + 1):
        nxt = []
        for logp, diff, trail in states:
            add_rot = 1 if (r - 1) % 2 == 0 else 8
            cands = _add_candidates(diff[0], _rol(diff[1], add_rot, bits), bits, rng, candidates)
            for out, p in cands:
                new, p2 = cham_round_diffs(diff, out, r - 1, bits)
                if p2 <= 0:
                    continue
                entry = {
                    "round": r,
                    "in": tuple(diff),
                    "out": tuple(new),
                    "probability_log2": round(math.log2(p2), 6),
                }
                nxt.append((logp + math.log2(p2), new, trail + [entry]))
        if not nxt:
            break
        nxt.sort(key=lambda item: item[0], reverse=True)
        states = nxt[:beam_width]
    if not states:
        raise RuntimeError("no CHAM differential trail found")
    return _finish("cham", rounds, states, bits, 4, time.time() - t0, verify_cham_trail)


def verify_cham_trail(trail: List[Dict[str, Any]], bits: int = 32,
                      words: int = 4) -> Dict[str, Any]:
    total = 0.0
    prev: Optional[Tuple[int, ...]] = None
    for entry in trail:
        d_in = tuple(int(x) for x in entry["in"])
        d_out = tuple(int(x) for x in entry["out"])
        if prev is not None and d_in != prev:
            return {"ok": False, "message": f"round {entry['round']}: boundary mismatch"}
        r = int(entry["round"]) - 1
        rot = 8 if r % 2 == 0 else 1
        add_rot = 1 if r % 2 == 0 else 8
        out = _ror(d_out[3], rot, bits)
        p = arx.add_diff_prob(d_in[0], _rol(d_in[1], add_rot, bits), out, bits)
        if p <= 0:
            return {"ok": False, "message": f"round {entry['round']}: zero probability"}
        expected = (d_in[1], d_in[2], d_in[3], _rol(out, rot, bits))
        if expected != d_out:
            return {"ok": False, "message": f"round {entry['round']}: output mismatch"}
        total += math.log2(p)
        prev = d_out
    return {"ok": True, "probability_log2": round(total, 6), "rounds": len(trail)}


# ---------------------------------------------------------------------------
# SPARX
# ---------------------------------------------------------------------------

def _sparx_linear(diff: Sequence[int], words: int) -> Tuple[int, ...]:
    state = list(diff)
    if words == 4:
        tmp = _rol(state[0] ^ state[1], 8, 16)
        state[2] ^= state[0] ^ tmp
        state[3] ^= state[1] ^ tmp
        state[0], state[2] = state[2], state[0]
        state[1], state[3] = state[3], state[1]
    else:
        tmp = _rol(state[0] ^ state[1] ^ state[2] ^ state[3], 8, 16)
        state[4] ^= state[2] ^ tmp
        state[5] ^= state[1] ^ tmp
        state[6] ^= state[0] ^ tmp
        state[7] ^= state[3] ^ tmp
        for i in range(4):
            state[i], state[i + 4] = state[i + 4], state[i]
    return tuple(word & MASK16 for word in state)


def sparx_round_diffs(diff: Sequence[int], outs: Sequence[int],
                      words: int) -> Tuple[Tuple[int, ...], float]:
    state = list(diff)
    p = 1.0
    for pair in range(words // 2):
        a, b = state[2 * pair], state[2 * pair + 1]
        prob, (na, nb) = arx.speck_round_diffs(a, b, outs[pair], 9, 2, 16)
        if prob <= 0:
            return tuple([0] * words), 0.0
        p *= prob
        state[2 * pair], state[2 * pair + 1] = na, nb
    return _sparx_linear(state, words), p


def search_sparx(rounds: int, words: int = 4, beam_width: int = 12,
                 candidates: int = 4, seed: int = 0) -> ArxTrail:
    t0 = time.time()
    rng = random.Random(seed)
    states = [(0.0, start, []) for start in _start_states(words, 16)]
    for r in range(1, rounds + 1):
        nxt = []
        for logp, diff, trail in states:
            choices = []
            for pair in range(words // 2):
                a, b = diff[2 * pair], diff[2 * pair + 1]
                raw = arx._candidate_dx_out(a, b, 9, 16, rng, candidates * 2)
                vals = []
                for out in raw:
                    p, _ = arx.speck_round_diffs(a, b, out, 9, 2, 16)
                    if p > 0:
                        vals.append((out, p))
                vals.sort(key=lambda item: item[1], reverse=True)
                choices.append(vals[:candidates])
            for combo in itertools.product(*choices):
                outs = [item[0] for item in combo]
                p = 1.0
                for _, prob in combo:
                    p *= prob
                new, p2 = sparx_round_diffs(diff, outs, words)
                if p2 <= 0:
                    continue
                entry = {
                    "round": r,
                    "in": tuple(diff),
                    "out": tuple(new),
                    "probability_log2": round(math.log2(p2), 6),
                }
                nxt.append((logp + math.log2(p2), new, trail + [entry]))
        if not nxt:
            break
        nxt.sort(key=lambda item: item[0], reverse=True)
        states = nxt[:beam_width]
    if not states:
        raise RuntimeError("no SPARX differential trail found")
    return _finish("sparx", rounds, states, 16, words, time.time() - t0, verify_sparx_trail)


def verify_sparx_trail(trail: List[Dict[str, Any]], bits: int = 16,
                       words: int = 4) -> Dict[str, Any]:
    total = 0.0
    prev: Optional[Tuple[int, ...]] = None
    for entry in trail:
        d_in = tuple(int(x) for x in entry["in"])
        d_out = tuple(int(x) for x in entry["out"])
        if prev is not None and d_in != prev:
            return {"ok": False, "message": f"round {entry['round']}: boundary mismatch"}
        # The linear layer is invertible, so reconstruct the pre-linear state.
        state = list(d_out)
        if words == 4:
            state[0], state[2] = state[2], state[0]
            state[1], state[3] = state[3], state[1]
            tmp = _rol(state[0] ^ state[1], 8, 16)
            state[2] ^= state[0] ^ tmp
            state[3] ^= state[1] ^ tmp
        else:
            for i in range(4):
                state[i], state[i + 4] = state[i + 4], state[i]
            tmp = _rol(state[0] ^ state[1] ^ state[2] ^ state[3], 8, 16)
            state[4] ^= state[2] ^ tmp
            state[5] ^= state[1] ^ tmp
            state[6] ^= state[0] ^ tmp
            state[7] ^= state[3] ^ tmp
        p = 1.0
        for pair in range(words // 2):
            a, b = d_in[2 * pair], d_in[2 * pair + 1]
            na, nb = state[2 * pair], state[2 * pair + 1]
            # Invert the Speck round to recover dx_out.
            dx_out = na
            prob, (ca, cb) = arx.speck_round_diffs(a, b, dx_out, 9, 2, 16)
            if prob <= 0 or (ca, cb) != (na, nb):
                return {"ok": False, "message": f"round {entry['round']}: ARX mismatch"}
            p *= prob
        total += math.log2(p)
        prev = d_out
    return {"ok": True, "probability_log2": round(total, 6), "rounds": len(trail)}
