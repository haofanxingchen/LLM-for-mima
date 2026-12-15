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
# SHA-256 compression trace and single-step word solver
# ---------------------------------------------------------------------------

SHA256_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
SHA256_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


def _sha256_sigma0(x: int) -> int:
    return _ror(x, 2) ^ _ror(x, 13) ^ _ror(x, 22)


def _sha256_sigma1(x: int) -> int:
    return _ror(x, 6) ^ _ror(x, 11) ^ _ror(x, 25)


def _sha256_lsigma0(x: int) -> int:
    return _ror(x, 7) ^ _ror(x, 18) ^ (x >> 3)


def _sha256_lsigma1(x: int) -> int:
    return _ror(x, 17) ^ _ror(x, 19) ^ (x >> 10)


def sha256_schedule(block: bytes) -> List[int]:
    if len(block) != 64:
        raise ValueError("SHA-256 block must be 64 bytes")
    w = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        w.append((_sha256_lsigma1(w[t - 2]) + w[t - 7] +
                  _sha256_lsigma0(w[t - 15]) + w[t - 16]) & MASK32)
    return w


def sha256_trace(block: bytes, state: Sequence[int] = SHA256_IV) -> List[Tuple[int, ...]]:
    w = sha256_schedule(block)
    a, b, c, d, e, f, g, h = state
    trace = []
    for t in range(64):
        t1 = (h + _sha256_sigma1(e) + ((e & f) ^ ((~e & MASK32) & g)) +
              SHA256_K[t] + w[t]) & MASK32
        t2 = (_sha256_sigma0(a) + ((a & b) ^ (a & c) ^ (b & c))) & MASK32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & MASK32, c, b, a, (t1 + t2) & MASK32
        trace.append((a, b, c, d, e, f, g, h))
    return trace


def sha256_compress(block: bytes, state: Sequence[int] = SHA256_IV) -> Tuple[int, ...]:
    final = sha256_trace(block, state)[-1]
    return tuple((x + y) & MASK32 for x, y in zip(final, state))


def _sha256_pad(data: bytes) -> bytes:
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data = data + b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    return data + struct.pack(">Q", bit_len)


def sha256_digest(data: bytes) -> str:
    state = SHA256_IV
    padded = _sha256_pad(data)
    for offset in range(0, len(padded), 64):
        state = sha256_compress(padded[offset:offset + 64], state)
    return b"".join(struct.pack(">I", word) for word in state).hex()


def modify_sha256_word(block: bytes, step: int, target_e: int,
                       state: Sequence[int] = SHA256_IV) -> Dict[str, Any]:
    if not 0 <= step < 64:
        raise ValueError("step must be in 0..63")
    if len(block) != 64:
        raise ValueError("SHA-256 block must be 64 bytes")
    w = sha256_schedule(block)
    a, b, c, d, e, f, g, h = state
    for t in range(step):
        t1 = (h + _sha256_sigma1(e) + ((e & f) ^ ((~e & MASK32) & g)) +
              SHA256_K[t] + w[t]) & MASK32
        t2 = (_sha256_sigma0(a) + ((a & b) ^ (a & c) ^ (b & c))) & MASK32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & MASK32, c, b, a, (t1 + t2) & MASK32
    t1_target = (target_e - d) & MASK32
    w[step] = (t1_target - h - _sha256_sigma1(e) -
               ((e & f) ^ ((~e & MASK32) & g)) - SHA256_K[step]) & MASK32
    if step < 16:
        new_block = struct.pack(">16I", *w[:16])
    else:
        new_block = block
    trace = sha256_trace(new_block, state) if step < 16 else sha256_trace(block, state)
    return {
        "ok": trace[step][4] == (target_e & MASK32),
        "word_index": step,
        "word_value": f"{w[step]:08x}",
        "target_e": f"{target_e & MASK32:08x}",
        "actual_e": f"{trace[step][4]:08x}",
        "block_hex": new_block.hex(),
        "direct_message_word": step < 16,
    }


# ---------------------------------------------------------------------------
# SHA-512 compression trace and single-step word solver
# ---------------------------------------------------------------------------

MASK64 = (1 << 64) - 1
SHA512_IV = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1, 0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
)


def _ror64(x: int, n: int) -> int:
    n %= 64
    return ((x >> n) | (x << (64 - n))) & MASK64


def _rol64(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK64


def _sha512_sigma0(x: int) -> int:
    return _ror64(x, 28) ^ _ror64(x, 34) ^ _ror64(x, 39)


def _sha512_sigma1(x: int) -> int:
    return _ror64(x, 14) ^ _ror64(x, 18) ^ _ror64(x, 41)


def _sha512_lsigma0(x: int) -> int:
    return _ror64(x, 1) ^ _ror64(x, 8) ^ (x >> 7)


def _sha512_lsigma1(x: int) -> int:
    return _ror64(x, 19) ^ _ror64(x, 61) ^ (x >> 6)


def _icbrt(n: int) -> int:
    lo, hi = 0, 1
    while hi ** 3 <= n:
        hi *= 2
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _sha512_constants() -> List[int]:
    # First 80 primes and the first 64 bits of their cube-root fractions.
    primes: List[int] = []
    candidate = 2
    while len(primes) < 80:
        if all(candidate % p for p in primes if p * p <= candidate):
            primes.append(candidate)
        candidate += 1
    return [(_icbrt(p << 192) & MASK64) for p in primes]


SHA512_K = _sha512_constants()


def sha512_schedule(block: bytes) -> List[int]:
    if len(block) != 128:
        raise ValueError("SHA-512 block must be 128 bytes")
    w = list(struct.unpack(">16Q", block))
    for t in range(16, 80):
        w.append((_sha512_lsigma1(w[t - 2]) + w[t - 7] +
                  _sha512_lsigma0(w[t - 15]) + w[t - 16]) & MASK64)
    return w


def sha512_trace(block: bytes, state: Sequence[int] = SHA512_IV) -> List[Tuple[int, ...]]:
    w = sha512_schedule(block)
    a, b, c, d, e, f, g, h = state
    trace = []
    for t in range(80):
        t1 = (h + _sha512_sigma1(e) + ((e & f) ^ ((~e & MASK64) & g)) +
              SHA512_K[t] + w[t]) & MASK64
        t2 = (_sha512_sigma0(a) + ((a & b) ^ (a & c) ^ (b & c))) & MASK64
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & MASK64, c, b, a, (t1 + t2) & MASK64
        trace.append((a, b, c, d, e, f, g, h))
    return trace


def sha512_compress(block: bytes, state: Sequence[int] = SHA512_IV) -> Tuple[int, ...]:
    final = sha512_trace(block, state)[-1]
    return tuple((x + y) & MASK64 for x, y in zip(final, state))


def _sha512_pad(data: bytes) -> bytes:
    bit_len = (len(data) * 8) & ((1 << 128) - 1)
    data = data + b"\x80"
    while len(data) % 128 != 112:
        data += b"\x00"
    return data + bit_len.to_bytes(16, "big")


def sha512_digest(data: bytes) -> str:
    state = SHA512_IV
    padded = _sha512_pad(data)
    for offset in range(0, len(padded), 128):
        state = sha512_compress(padded[offset:offset + 128], state)
    return b"".join(struct.pack(">Q", word) for word in state).hex()


def modify_sha512_word(block: bytes, step: int, target_e: int,
                       state: Sequence[int] = SHA512_IV) -> Dict[str, Any]:
    if not 0 <= step < 80:
        raise ValueError("step must be in 0..79")
    if len(block) != 128:
        raise ValueError("SHA-512 block must be 128 bytes")
    w = sha512_schedule(block)
    a, b, c, d, e, f, g, h = state
    for t in range(step):
        t1 = (h + _sha512_sigma1(e) + ((e & f) ^ ((~e & MASK64) & g)) +
              SHA512_K[t] + w[t]) & MASK64
        t2 = (_sha512_sigma0(a) + ((a & b) ^ (a & c) ^ (b & c))) & MASK64
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & MASK64, c, b, a, (t1 + t2) & MASK64
    t1_target = (target_e - d) & MASK64
    w[step] = (t1_target - h - _sha512_sigma1(e) -
               ((e & f) ^ ((~e & MASK64) & g)) - SHA512_K[step]) & MASK64
    if step < 16:
        new_block = struct.pack(">16Q", *w[:16])
    else:
        new_block = block
    trace = sha512_trace(new_block, state) if step < 16 else sha512_trace(block, state)
    return {
        "ok": trace[step][4] == (target_e & MASK64),
        "word_index": step,
        "word_value": f"{w[step]:016x}",
        "target_e": f"{target_e & MASK64:016x}",
        "actual_e": f"{trace[step][4]:016x}",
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


def sm3_step_tt1(block: bytes, step: int, state: Sequence[int] = SM3_IV) -> int:
    """Return TT1 for one SM3 step (for message-modification checks)."""
    w, w1 = sm3_schedule(block)
    a, b, c, d, e, f, g, h = state
    for j in range(step):
        t = 0x79CC4519 if j < 16 else 0x7A879D8A
        ss1 = _rol((_rol(a, 12) + e + _rol(t, j)) & MASK32, 7)
        ss2 = ss1 ^ _rol(a, 12)
        ff = (a ^ b ^ c) if j < 16 else ((a & b) | (a & c) | (b & c))
        gg = (e ^ f ^ g) if j < 16 else ((e & f) | ((~e & MASK32) & g))
        tt1 = (ff + d + ss2 + w1[j]) & MASK32
        tt2 = (gg + h + ss1 + w[j]) & MASK32
        d, c, b, a = c, _rol(b, 9), a, tt1
        h, g, f, e = g, _rol(f, 19), e, _sm3_p0(tt2)
    t = 0x79CC4519 if step < 16 else 0x7A879D8A
    ss1 = _rol((_rol(a, 12) + e + _rol(t, step)) & MASK32, 7)
    ss2 = ss1 ^ _rol(a, 12)
    ff = (a ^ b ^ c) if step < 16 else ((a & b) | (a & c) | (b & c))
    return (ff + d + ss2 + w1[step]) & MASK32


def modify_sm3_word(block: bytes, step: int, target_tt1: int,
                    state: Sequence[int] = SM3_IV) -> Dict[str, Any]:
    """Force TT1 at an early SM3 step by changing a direct message word.

    Only steps 0..15 are supported: for these steps the schedule word
    ``W'[step] = W[step] ^ W[step+4]`` can be controlled through the direct
    message word W[step] without changing W[step+4].
    """
    if not 0 <= step < 16:
        raise ValueError("SM3 step modification currently supports steps 0..15")
    if len(block) != 64:
        raise ValueError("SM3 block must be 64 bytes")
    w, w1 = sm3_schedule(block)
    a, b, c, d, e, f, g, h = state
    for j in range(step):
        t = 0x79CC4519 if j < 16 else 0x7A879D8A
        ss1 = _rol((_rol(a, 12) + e + _rol(t, j)) & MASK32, 7)
        ss2 = ss1 ^ _rol(a, 12)
        ff = (a ^ b ^ c) if j < 16 else ((a & b) | (a & c) | (b & c))
        gg = (e ^ f ^ g) if j < 16 else ((e & f) | ((~e & MASK32) & g))
        tt1 = (ff + d + ss2 + w1[j]) & MASK32
        tt2 = (gg + h + ss1 + w[j]) & MASK32
        d, c, b, a = c, _rol(b, 9), a, tt1
        h, g, f, e = g, _rol(f, 19), e, _sm3_p0(tt2)
    t = 0x79CC4519 if step < 16 else 0x7A879D8A
    ss1 = _rol((_rol(a, 12) + e + _rol(t, step)) & MASK32, 7)
    ss2 = ss1 ^ _rol(a, 12)
    ff = (a ^ b ^ c) if step < 16 else ((a & b) | (a & c) | (b & c))
    desired_w1 = (target_tt1 - (ff + d + ss2)) & MASK32
    words = list(w[:16])
    words[step] = (desired_w1 ^ w[step + 4]) & MASK32
    new_block = struct.pack(">16I", *words)
    actual = sm3_step_tt1(new_block, step, state)
    return {
        "ok": actual == (target_tt1 & MASK32),
        "word_index": step,
        "word_value": f"{words[step]:08x}",
        "target_tt1": f"{target_tt1 & MASK32:08x}",
        "actual_tt1": f"{actual:08x}",
        "block_hex": new_block.hex(),
        "direct_message_word": True,
    }


def sample_hash_differential(algorithm: str, message: bytes, xor_diff: bytes,
                             samples: int = 1000, target: Optional[bytes] = None,
                             seed: int = 0, top_n: int = 5) -> HashDiffResult:
    import time

    t0 = time.time()
    algorithm = algorithm.lower()
    if algorithm not in ("md5", "sha1", "sha256", "sha512", "sm3"):
        raise ValueError("hash sampler currently supports md5, sha1, sha256, sha512, sm3")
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
