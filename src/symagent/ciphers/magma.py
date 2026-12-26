"""Magma (GOST R 34.12-2015 / IETF RFC 8891) 64-bit Feistel block cipher.

64-bit block, 256-bit key, 32 Feistel rounds with 8 distinct 4-bit S-boxes (pi_0..pi_7)
and 11-bit left rotation.
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .base import BlockCipher

MASK32 = 0xFFFFFFFF

# GOST R 34.12-2015 / RFC 8891 Section 4.1 S-boxes (pi_0 .. pi_7, pi_0 applied to lowest nibble)
SBOXES = (
    (12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1),
    (6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15),
    (11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0),
    (12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11),
    (7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12),
    (5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0),
    (8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7),
    (1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2),
)


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def _g(a: int, k: int) -> int:
    t = (a + k) & MASK32
    y = 0
    for i in range(8):
        nib = (t >> (4 * i)) & 0xF
        y |= SBOXES[i][nib] << (4 * i)
    return _rotl32(y, 11)


class MagmaCipher(BlockCipher):
    """GOST R 34.12-2015 Magma 64-bit block / 256-bit key Feistel cipher."""

    block_bytes = 8
    key_bytes = 32
    rounds = 32

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) != 32:
            raise ValueError("Magma key must be 32 bytes (256 bits)")
        self.key = key
        self.variant = variant or "Magma-64/256"
        kw = list(struct.unpack(">8I", key))
        self.round_keys: List[int] = kw * 3 + list(reversed(kw))

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 8:
            raise ValueError("Magma block must be 8 bytes")
        r = self.rounds if rounds is None else rounds
        left, right = struct.unpack(">2I", block)
        for i in range(r - 1):
            left, right = right, left ^ _g(right, self.round_keys[i])
        left = left ^ _g(right, self.round_keys[r - 1])
        return struct.pack(">2I", left, right)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 8:
            raise ValueError("Magma block must be 8 bytes")
        r = self.rounds if rounds is None else rounds
        left, right = struct.unpack(">2I", block)
        dec_keys = list(reversed(self.round_keys[:r]))
        for i in range(r - 1):
            left, right = right, left ^ _g(right, dec_keys[i])
        left = left ^ _g(right, dec_keys[r - 1])
        return struct.pack(">2I", left, right)
