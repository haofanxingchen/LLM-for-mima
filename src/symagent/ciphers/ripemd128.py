"""Pure-Python reference implementation of RIPEMD-128 (ISO/IEC 10118-3 / FSE 1996).

Implements the 1996 strengthened 128-bit dual-line ARX hash function by
Dobbertin, Bosselaers, and Preneel (4 rounds x 16 steps = 64 steps per line),
verified against all 9 official reference test vectors.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Sequence, Tuple

MASK32 = 0xFFFFFFFF

IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)

K_LEFT = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC)
K_RIGHT = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x00000000)

R_LEFT = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8),
    (3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12),
    (1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2),
)
R_RIGHT = (
    (5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12),
    (6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2),
    (15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13),
    (8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14),
)

S_LEFT = (
    (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),
    (7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12),
    (11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5),
    (11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12),
)
S_RIGHT = (
    (8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6),
    (9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11),
    (9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5),
    (15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8),
)


def _rol32(x: int, s: int) -> int:
    x &= MASK32
    return ((x << s) | (x >> (32 - s))) & MASK32


def _f(round_idx: int, x: int, y: int, z: int) -> int:
    if round_idx == 0:
        return (x ^ y ^ z) & MASK32
    if round_idx == 1:
        return ((x & y) | ((~x & MASK32) & z)) & MASK32
    if round_idx == 2:
        return ((x | (~y & MASK32)) ^ z) & MASK32
    return ((x & z) | (y & (~z & MASK32))) & MASK32


def ripemd128_compress(
    h: Sequence[int],
    block_words: Sequence[int],
    *,
    steps: int = 64,
) -> Tuple[List[int], List[int], List[int]]:
    """Run ``steps`` (1..64) of RIPEMD-128 dual-line compression.

    Returns ``(new_h, left_state, right_state)``.
    """
    al, bl, cl, dl = [w & MASK32 for w in h[:4]]
    ar, br, cr, dr = al, bl, cl, dl
    n_steps = max(1, min(64, int(steps)))

    for j in range(n_steps):
        q = j // 16
        i = j % 16
        tl = _rol32(al + _f(q, bl, cl, dl) + block_words[R_LEFT[q][i]] + K_LEFT[q], S_LEFT[q][i])
        al, bl, cl, dl = dl, tl, bl, cl

        tr = _rol32(ar + _f(3 - q, br, cr, dr) + block_words[R_RIGHT[q][i]] + K_RIGHT[q], S_RIGHT[q][i])
        ar, br, cr, dr = dr, tr, br, cr

    new_h = [
        (h[1] + cl + dr) & MASK32,
        (h[2] + dl + ar) & MASK32,
        (h[3] + al + br) & MASK32,
        (h[0] + bl + cr) & MASK32,
    ]
    return new_h, [al, bl, cl, dl], [ar, br, cr, dr]


def ripemd128_digest(data: bytes, *, steps: int = 64) -> bytes:
    """Compute standard 16-byte RIPEMD-128 digest (supports reduced ``steps``)."""
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    pad_zeros = (55 - len(data)) % 64
    padded = data + b"\x80" + bytes(pad_zeros) + struct.pack("<Q", bit_len)

    h = list(IV)
    for off in range(0, len(padded), 64):
        words = struct.unpack("<16I", padded[off:off + 64])
        h, _, _ = ripemd128_compress(h, words, steps=steps)
    return struct.pack("<4I", *h)


class Ripemd128Hash:
    """ISO/IEC 10118-3 RIPEMD-128 hash adapter compatible with ``symagent verify``."""

    block_bytes = 64

    def __init__(
        self,
        key: bytes = b"",
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        self.variant = variant or "RIPEMD-128"

    def digest(self, data: bytes) -> bytes:
        return ripemd128_digest(data)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()
