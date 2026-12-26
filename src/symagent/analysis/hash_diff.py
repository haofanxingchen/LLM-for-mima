"""Hash differential sampling and a small MD5 message-modification primitive.

The full-hash sampler works through the public hash adapters (MD5/SHA-1/SM3).
It is an *empirical* differential evaluator, not a collision-path search.

The MD5 part adds a pure-Python compression trace so a single message word can
be solved to force one step's output.  This is the basic building block of
message modification; it is not a complete collision attack.
"""

from __future__ import annotations

import hashlib
import math
import random
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

MASK32 = 0xFFFFFFFF
IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
SHIFTS = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]
T = [int(abs(math.sin(i + 1)) * (1 << 32)) & MASK32 for i in range(64)]


def _rol(x: int, n: int) -> int:
    n %= 32
    return ((x << n) | (x >> (32 - n))) & MASK32


def _ror(x: int, n: int) -> int:
    n %= 32
    return ((x >> n) | (x << (32 - n))) & MASK32


def _md5_func(i: int, b: int, c: int, d: int) -> Tuple[int, int]:
    if i < 16:
        return (b & c) | (~b & d), i
    if i < 32:
        return (d & b) | (~d & c), (5 * i + 1) % 16
    if i < 48:
        return b ^ c ^ d, (3 * i + 5) % 16
    return c ^ (b | (~d & MASK32)), (7 * i) % 16


def md5_trace(block: bytes, state: Sequence[int] = IV) -> List[Tuple[int, int, int, int]]:
    if len(block) != 64:
        raise ValueError("MD5 block must be 64 bytes")
    x = list(struct.unpack("<16I", block))
    a, b, c, d = state
    trace = []
    for i in range(64):
        f, g = _md5_func(i, b, c, d)
        b_new = (b + _rol((a + f + x[g] + T[i]) & MASK32, SHIFTS[i])) & MASK32
        a, b, c, d = d, b_new, b, c
        trace.append((a, b, c, d))
    return trace


def md5_compress(block: bytes, state: Sequence[int] = IV) -> Tuple[int, int, int, int]:
    if len(block) != 64:
        raise ValueError("MD5 block must be 64 bytes")
    x = list(struct.unpack("<16I", block))
    a, b, c, d = state
    for i in range(64):
        f, g = _md5_func(i, b, c, d)
        b_new = (b + _rol((a + f + x[g] + T[i]) & MASK32, SHIFTS[i])) & MASK32
        a, b, c, d = d, b_new, b, c
    aa, bb, cc, dd = state
    return ((aa + a) & MASK32, (bb + b) & MASK32, (cc + c) & MASK32, (dd + d) & MASK32)


def _md5_pad(data: bytes) -> bytes:
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data = data + b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    return data + struct.pack("<Q", bit_len)


def md5_digest(data: bytes) -> str:
    state = IV
    padded = _md5_pad(data)
    for offset in range(0, len(padded), 64):
        state = md5_compress(padded[offset:offset + 64], state)
    return b"".join(struct.pack("<I", word) for word in state).hex()


def modify_md5_word(block: bytes, step: int, target_b: int,
                    state: Sequence[int] = IV) -> Dict[str, Any]:
    """Set one message word so the chosen MD5 step ends with ``target_b``.

    This is a single-step modification.  It does not preserve later steps;
    message modification normally iterates this primitive.
    """
    if not 0 <= step < 64:
        raise ValueError("step must be in 0..63")
    if len(block) != 64:
        raise ValueError("MD5 block must be 64 bytes")
    x = list(struct.unpack("<16I", block))
    # State before the requested step: replay steps 0..step-1.
    a, b, c, d = state
    for i in range(step):
        f, g = _md5_func(i, b, c, d)
        b_new = (b + _rol((a + f + x[g] + T[i]) & MASK32, SHIFTS[i])) & MASK32
        a, b, c, d = d, b_new, b, c
    f, g = _md5_func(step, b, c, d)
    target_b &= MASK32
    rotr = (target_b - b) & MASK32
    value = (_ror(rotr, SHIFTS[step]) - a - f - T[step]) & MASK32
    x[g] = value
    new_block = struct.pack("<16I", *x)
    trace = md5_trace(new_block, state)
    return {
        "ok": trace[step][1] == target_b,
        "word_index": g,
        "word_value": f"{value:08x}",
        "target_b": f"{target_b:08x}",
        "actual_b": f"{trace[step][1]:08x}",
        "block_hex": new_block.hex(),
    }


@dataclass
class HashDiffResult:
    algorithm: str
    samples: int
    target_hits: Optional[int]
    probability: Optional[float]
    top_differences: List[Dict[str, Any]]
    message_diff: str
    target_diff: Optional[str]
    seconds: float
    message: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "method": "hash-differential",
            "samples": self.samples,
            "target_hits": self.target_hits,
            "probability": self.probability,
            "top_differences": self.top_differences,
            "message_diff": self.message_diff,
            "target_diff": self.target_diff,
            "seconds": self.seconds,
            "message": self.message,
            "evidence": self.evidence,
            "verified": False,
            "empirical": True,
        }


# ---------------------------------------------------------------------------
# SHA-1 compression trace and single-step word solver
# ---------------------------------------------------------------------------

SHA1_IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)


def _sha1_f(t: int, b: int, c: int, d: int) -> int:
    if t < 20:
        return (b & c) | ((~b & MASK32) & d)
    if t < 40:
        return b ^ c ^ d
    if t < 60:
        return (b & c) | (b & d) | (c & d)
    return b ^ c ^ d


def sha1_schedule(block: bytes) -> List[int]:
    if len(block) != 64:
        raise ValueError("SHA-1 block must be 64 bytes")
    w = list(struct.unpack(">16I", block))
    for t in range(16, 80):
        w.append(_rol(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1))
    return w


def sha1_trace(block: bytes, state: Sequence[int] = SHA1_IV) -> List[Tuple[int, int, int, int, int]]:
    w = sha1_schedule(block)
    a, b, c, d, e = state
    trace = []
    for t in range(80):
        k = (0x5A827999 if t < 20 else 0x6ED9EBA1 if t < 40
             else 0x8F1BBCDC if t < 60 else 0xCA62C1D6)
        temp = (_rol(a, 5) + _sha1_f(t, b, c, d) + e + k + w[t]) & MASK32
        e, d, c, b, a = d, c, _rol(b, 30), a, temp
        trace.append((a, b, c, d, e))
    return trace


def sha1_compress(block: bytes, state: Sequence[int] = SHA1_IV) -> Tuple[int, ...]:
    w = sha1_schedule(block)
    a, b, c, d, e = state
    for t in range(80):
        k = (0x5A827999 if t < 20 else 0x6ED9EBA1 if t < 40
             else 0x8F1BBCDC if t < 60 else 0xCA62C1D6)
        temp = (_rol(a, 5) + _sha1_f(t, b, c, d) + e + k + w[t]) & MASK32
        e, d, c, b, a = d, c, _rol(b, 30), a, temp
    return tuple((x + y) & MASK32 for x, y in zip((a, b, c, d, e), state))


def _sha1_pad(data: bytes) -> bytes:
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data = data + b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    return data + struct.pack(">Q", bit_len)


def sha1_digest(data: bytes) -> str:
    state = SHA1_IV
    padded = _sha1_pad(data)
    for offset in range(0, len(padded), 64):
        state = sha1_compress(padded[offset:offset + 64], state)
    return b"".join(struct.pack(">I", word) for word in state).hex()


def modify_sha1_word(block: bytes, step: int, target_a: int,
                     state: Sequence[int] = SHA1_IV) -> Dict[str, Any]:
    if not 0 <= step < 80:
        raise ValueError("step must be in 0..79")
    if len(block) != 64:
        raise ValueError("SHA-1 block must be 64 bytes")
    w = sha1_schedule(block)
    a, b, c, d, e = state
    for t in range(step):
        k = (0x5A827999 if t < 20 else 0x6ED9EBA1 if t < 40
             else 0x8F1BBCDC if t < 60 else 0xCA62C1D6)
        temp = (_rol(a, 5) + _sha1_f(t, b, c, d) + e + k + w[t]) & MASK32
        e, d, c, b, a = d, c, _rol(b, 30), a, temp
    k = (0x5A827999 if step < 20 else 0x6ED9EBA1 if step < 40
         else 0x8F1BBCDC if step < 60 else 0xCA62C1D6)
    base = (_rol(a, 5) + _sha1_f(step, b, c, d) + e + k) & MASK32
    w[step] = (target_a - base) & MASK32
    if step < 16:
        new_block = struct.pack(">16I", *w[:16])
    else:
        # A schedule word above 15 is not a direct message word; report the
        # modified schedule value and keep the original block.
        new_block = block
    trace = sha1_trace(block, state) if step >= 16 else sha1_trace(new_block, state)
    return {
        "ok": trace[step][0] == (target_a & MASK32),
        "word_index": step,
        "word_value": f"{w[step]:08x}",
        "target_a": f"{target_a & MASK32:08x}",
        "actual_a": f"{trace[step][0]:08x}",
        "block_hex": new_block.hex(),
        "direct_message_word": step < 16,
    }


# ---------------------------------------------------------------------------
# SM3 compression trace
# ---------------------------------------------------------------------------

SM3_IV = (0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
          0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E)


def _sm3_p0(x: int) -> int:
    return x ^ _rol(x, 9) ^ _rol(x, 17)


def _sm3_p1(x: int) -> int:
    return x ^ _rol(x, 15) ^ _rol(x, 23)


def sm3_schedule(block: bytes) -> Tuple[List[int], List[int]]:
    if len(block) != 64:
        raise ValueError("SM3 block must be 64 bytes")
    w = list(struct.unpack(">16I", block))
    for j in range(16, 68):
        w.append(_sm3_p1(w[j - 16] ^ w[j - 9] ^ _rol(w[j - 3], 15))
                 ^ _rol(w[j - 13], 7) ^ w[j - 6])
    w1 = [w[j] ^ w[j + 4] for j in range(64)]
    return w, w1


def sm3_trace(block: bytes, state: Sequence[int] = SM3_IV) -> List[Tuple[int, ...]]:
    w, w1 = sm3_schedule(block)
    a, b, c, d, e, f, g, h = state
    trace = []
    for j in range(64):
        t = 0x79CC4519 if j < 16 else 0x7A879D8A
        ss1 = _rol((_rol(a, 12) + e + _rol(t, j)) & MASK32, 7)
        ss2 = ss1 ^ _rol(a, 12)
        ff = (a ^ b ^ c) if j < 16 else ((a & b) | (a & c) | (b & c))
        gg = (e ^ f ^ g) if j < 16 else ((e & f) | ((~e & MASK32) & g))
        tt1 = (ff + d + ss2 + w1[j]) & MASK32
        tt2 = (gg + h + ss1 + w[j]) & MASK32
        d, c, b, a = c, _rol(b, 9), a, tt1
        h, g, f, e = g, _rol(f, 19), e, _sm3_p0(tt2)
        trace.append((a, b, c, d, e, f, g, h))
    return trace


def sm3_compress(block: bytes, state: Sequence[int] = SM3_IV) -> Tuple[int, ...]:
    trace = sm3_trace(block, state)
    final = trace[-1]
    return tuple((x ^ y) & MASK32 for x, y in zip(final, state))


def _sm3_pad(data: bytes) -> bytes:
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data = data + b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    return data + struct.pack(">Q", bit_len)


def sm3_digest(data: bytes) -> str:
    state = SM3_IV
    padded = _sm3_pad(data)
    for offset in range(0, len(padded), 64):
        state = sm3_compress(padded[offset:offset + 64], state)
    return b"".join(struct.pack(">I", word) for word in state).hex()


def sample_hash_differential(algorithm: str, message: bytes, xor_diff: bytes,
                             samples: int = 1000, target: Optional[bytes] = None,
                             seed: int = 0, top_n: int = 5) -> HashDiffResult:
    import time

    t0 = time.time()
    algorithm = algorithm.lower()
    if algorithm not in ("md5", "sha1", "sm3"):
        raise ValueError("hash sampler currently supports md5, sha1, sm3")
    if len(message) != len(xor_diff):
        raise ValueError("message and xor_diff must have the same length")
    rng = random.Random(seed)
    counts: Dict[str, int] = {}
    hits = 0
    for _ in range(max(1, int(samples))):
        base = bytes(rng.randrange(256) for _ in range(len(message)))
        other = bytes(a ^ b for a, b in zip(base, xor_diff))
        left = hashlib.new(algorithm, base).digest()
        right = hashlib.new(algorithm, other).digest()
        diff = bytes(a ^ b for a, b in zip(left, right)).hex()
        counts[diff] = counts.get(diff, 0) + 1
        if target is not None and bytes.fromhex(diff) == target:
            hits += 1
    top = sorted(counts.items(), key=lambda item: item[1], reverse=True)[:top_n]
    probability = (hits / samples) if target is not None else None
    return HashDiffResult(
        algorithm=algorithm,
        samples=samples,
        target_hits=hits if target is not None else None,
        probability=probability,
        top_differences=[{"diff": diff, "count": count} for diff, count in top],
        message_diff=xor_diff.hex(),
        target_diff=target.hex() if target is not None else None,
        seconds=round(time.time() - t0, 3),
        message="full-hash sampling; this is not a compression-path search",
    )
