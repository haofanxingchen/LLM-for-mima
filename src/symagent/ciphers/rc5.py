"""RC5-32/12/16 block cipher (Rivest, FSE 1994 / IETF RFC 2040).

Data-dependent rotation ARX-like Feistel cipher with 64-bit blocks,
12 rounds (26 32-bit subkeys), and 128-bit keys by default.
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


class Rc5Cipher(BlockCipher):
    """RC5-32/r/b block cipher (defaults to RC5-32/12/16 per RFC 2040)."""

    block_bytes = 8

    def __init__(self, key: bytes, variant: Optional[str] = None, rounds: int = 12):
        if variant:
            parts = variant.upper().replace("RC5-", "").split("/")
            if len(parts) >= 2 and parts[1].isdigit():
                rounds = int(parts[1])
        if rounds < 1:
            raise ValueError("RC5 rounds must be >= 1")
        self.key = key
        self.key_bytes = len(key)
        self.rounds = rounds
        self.subkeys: List[int] = self._expand_key(key, rounds)

    @staticmethod
    def _expand_key(key: bytes, rounds: int) -> List[int]:
        u = 4
        b = len(key)
        c = max(1, (b + u - 1) // u)
        padded = key + b"\x00" * (c * u - b)
        L = list(struct.unpack(f"<{c}I", padded))
        t = 2 * (rounds + 1)
        S = [(P32 + i * Q32) & MASK32 for i in range(t)]
        A = B = i = j = 0
        for _ in range(3 * max(t, c)):
            A = S[i] = _rotl32((S[i] + A + B) & MASK32, 3)
            B = L[j] = _rotl32((L[j] + A + B) & MASK32, (A + B) & 31)
            i = (i + 1) % t
            j = (j + 1) % c
        return S

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("RC5-32 block must be 8 bytes")
        r = self.rounds if rounds is None else rounds
        A, B = struct.unpack("<2I", block)
        S = self.subkeys
        A = (A + S[0]) & MASK32
        B = (B + S[1]) & MASK32
        for i in range(1, r + 1):
            A = (_rotl32(A ^ B, B & 31) + S[2 * i]) & MASK32
            B = (_rotl32(B ^ A, A & 31) + S[2 * i + 1]) & MASK32
        return struct.pack("<2I", A, B)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("RC5-32 block must be 8 bytes")
        r = self.rounds if rounds is None else rounds
        A, B = struct.unpack("<2I", block)
        S = self.subkeys
        for i in range(r, 0, -1):
            B = _rotr32((B - S[2 * i + 1]) & MASK32, A & 31) ^ A
            A = _rotr32((A - S[2 * i]) & MASK32, B & 31) ^ B
        B = (B - S[1]) & MASK32
        A = (A - S[0]) & MASK32
        return struct.pack("<2I", A, B)
