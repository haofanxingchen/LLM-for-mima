"""RC6-32/20/16 AES Finalist block cipher (Rivest et al., 1998).

128-bit block (4 x 32-bit words), 20 rounds, 128/192/256-bit key,
using quadratic transformation f(x) = x(2x + 1) mod 2^32 and data-dependent rotations.
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .base import BlockCipher

MASK32 = 0xFFFFFFFF
P32 = 0xB7E15163
Q32 = 0x9E3779B9


def _rotl32(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & MASK32 if n else (x & MASK32)


def _rotr32(x: int, n: int) -> int:
    n &= 31
    return ((x >> n) | (x << (32 - n))) & MASK32 if n else (x & MASK32)


class Rc6Cipher(BlockCipher):
    """RC6-32/20/b (AES Finalist, 128-bit block, 128/192/256-bit key)."""

    block_bytes = 16
    rounds = 20

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) not in (16, 24, 32):
            raise ValueError("RC6 key must be 16, 24, or 32 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.variant = variant or f"RC6-32/20/{len(key)}"
        self.subkeys: List[int] = self._expand_key(key, self.rounds)

    @staticmethod
    def _expand_key(key: bytes, rounds: int) -> List[int]:
        c = len(key) // 4
        L = list(struct.unpack(f"<{c}I", key))
        t = 2 * rounds + 4
        S = [(P32 + i * Q32) & MASK32 for i in range(t)]
        A = B = i = j = 0
        for _ in range(3 * max(t, c)):
            A = S[i] = _rotl32((S[i] + A + B) & MASK32, 3)
            B = L[j] = _rotl32((L[j] + A + B) & MASK32, (A + B) & 31)
            i = (i + 1) % t
            j = (j + 1) % c
        return S

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 16:
            raise ValueError("RC6 block must be 16 bytes")
        r = self.rounds if rounds is None else rounds
        A, B, C, D = struct.unpack("<4I", block)
        S = self.subkeys
        B = (B + S[0]) & MASK32
        D = (D + S[1]) & MASK32
        for i in range(1, r + 1):
            t = _rotl32((B * (2 * B + 1)) & MASK32, 5)
            u = _rotl32((D * (2 * D + 1)) & MASK32, 5)
            A = (_rotl32(A ^ t, u & 31) + S[2 * i]) & MASK32
            C = (_rotl32(C ^ u, t & 31) + S[2 * i + 1]) & MASK32
            A, B, C, D = B, C, D, A
        A = (A + S[2 * r + 2]) & MASK32
        C = (C + S[2 * r + 3]) & MASK32
        return struct.pack("<4I", A, B, C, D)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 16:
            raise ValueError("RC6 block must be 16 bytes")
        r = self.rounds if rounds is None else rounds
        A, B, C, D = struct.unpack("<4I", block)
        S = self.subkeys
        C = (C - S[2 * r + 3]) & MASK32
        A = (A - S[2 * r + 2]) & MASK32
        for i in range(r, 0, -1):
            A, B, C, D = D, A, B, C
            u = _rotl32((D * (2 * D + 1)) & MASK32, 5)
            t = _rotl32((B * (2 * B + 1)) & MASK32, 5)
            C = _rotr32((C - S[2 * i + 1]) & MASK32, t & 31) ^ u
            A = _rotr32((A - S[2 * i]) & MASK32, u & 31) ^ t
        D = (D - S[1]) & MASK32
        B = (B - S[0]) & MASK32
        return struct.pack("<4I", A, B, C, D)
