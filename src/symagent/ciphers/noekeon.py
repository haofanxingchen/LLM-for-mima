"""NOEKEON 128-bit block cipher (Daemen, Peeters, Van Assche, Rijmen — NESSIE 2000).

Supports both Direct Mode and Indirect Mode (default: Direct Mode, 16 rounds).
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .base import BlockCipher

MASK32 = 0xFFFFFFFF

ROUND_CONSTANTS = (
    0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
    0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A,
    0xD4,
)


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _theta(k: List[int], a: List[int]) -> List[int]:
    a = list(a)
    temp = a[0] ^ a[2]
    temp ^= _rotr32(temp, 8) ^ _rotl32(temp, 8)
    a[1] ^= temp
    a[3] ^= temp
    for i in range(4):
        a[i] ^= k[i]
    temp = a[1] ^ a[3]
    temp ^= _rotr32(temp, 8) ^ _rotl32(temp, 8)
    a[0] ^= temp
    a[2] ^= temp
    return a


def _gamma(a: List[int]) -> List[int]:
    a = list(a)
    a[1] ^= (~a[3] & MASK32) & (~a[2] & MASK32)
    a[0] ^= a[2] & a[1]
    a[0], a[3] = a[3], a[0]
    a[2] ^= a[0] ^ a[1] ^ a[3]
    a[1] ^= (~a[3] & MASK32) & (~a[2] & MASK32)
    a[0] ^= a[2] & a[1]
    return a


def _pi1(a: List[int]) -> List[int]:
    return [a[0], _rotl32(a[1], 1), _rotl32(a[2], 5), _rotl32(a[3], 2)]


def _pi2(a: List[int]) -> List[int]:
    return [a[0], _rotr32(a[1], 1), _rotr32(a[2], 5), _rotr32(a[3], 2)]


def _noekeon_round(k: List[int], a: List[int], rc1: int, rc2: int) -> List[int]:
    a = list(a)
    a[0] ^= rc1
    a = _theta(k, a)
    a[0] ^= rc2
    a = _pi1(a)
    a = _gamma(a)
    a = _pi2(a)
    return a


def _encrypt_words(k: List[int], a: List[int], rounds: int = 16) -> List[int]:
    state = list(a)
    for r in range(rounds):
        state = _noekeon_round(k, state, ROUND_CONSTANTS[r], 0)
    state[0] ^= ROUND_CONSTANTS[rounds]
    state = _theta(k, state)
    return state


class NoekeonCipher(BlockCipher):
    """NOEKEON 128-bit block cipher (Direct or Indirect mode)."""

    block_bytes = 16
    key_bytes = 16
    rounds = 16

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) != 16:
            raise ValueError("NOEKEON key must be 16 bytes")
        self.key = key
        self.indirect = bool(variant and "INDIRECT" in variant.upper())
        raw_k = list(struct.unpack(">4I", key))
        if self.indirect:
            self.working_key = _encrypt_words([0, 0, 0, 0], raw_k, 16)
        else:
            self.working_key = raw_k
        self.dec_key = _theta([0, 0, 0, 0], self.working_key)

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("NOEKEON block must be 16 bytes")
        r = self.rounds if rounds is None else rounds
        state = list(struct.unpack(">4I", block))
        out = _encrypt_words(self.working_key, state, r)
        return struct.pack(">4I", *out)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("NOEKEON block must be 16 bytes")
        r = self.rounds if rounds is None else rounds
        state = list(struct.unpack(">4I", block))
        for i in range(r, 0, -1):
            state = _noekeon_round(self.dec_key, state, 0, ROUND_CONSTANTS[i])
        state = _theta(self.dec_key, state)
        state[0] ^= ROUND_CONSTANTS[0]
        return struct.pack(">4I", *state)
