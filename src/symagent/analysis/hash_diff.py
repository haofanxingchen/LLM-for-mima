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
