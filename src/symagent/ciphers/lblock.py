"""Reference implementation of LBlock-80.

LBlock is a 64-bit block cipher with an 80-bit key, a 32-round variant
Feistel structure, eight 4-bit S-boxes and a nibble permutation.  The
implementation follows the ACNS 2011 specification.
"""

from __future__ import annotations

from .base import BlockCipher

SBOX = [
    [0xE, 0x9, 0xF, 0x0, 0xD, 0x4, 0xA, 0xB, 0x1, 0x2, 0x8, 0x3, 0x7, 0x6, 0xC, 0x5],
    [0x4, 0xB, 0xE, 0x9, 0xF, 0xD, 0x0, 0xA, 0x7, 0xC, 0x5, 0x6, 0x2, 0x8, 0x1, 0x3],
    [0x1, 0xE, 0x7, 0xC, 0xF, 0xD, 0x0, 0x6, 0xB, 0x5, 0x9, 0x3, 0x2, 0x4, 0x8, 0xA],
    [0x7, 0x6, 0x8, 0xB, 0x0, 0xF, 0x3, 0xE, 0x9, 0xA, 0xC, 0xD, 0x5, 0x2, 0x4, 0x1],
    [0xE, 0x5, 0xF, 0x0, 0x7, 0x2, 0xC, 0xD, 0x1, 0x8, 0x4, 0x9, 0xB, 0xA, 0x6, 0x3],
    [0x2, 0xD, 0xB, 0xC, 0xF, 0xE, 0x0, 0x9, 0x7, 0xA, 0x6, 0x3, 0x1, 0x8, 0x4, 0x5],
    [0xB, 0x9, 0x4, 0xE, 0x0, 0xF, 0xA, 0xD, 0x6, 0xC, 0x5, 0x7, 0x3, 0x8, 0x1, 0x2],
    [0xD, 0xA, 0xF, 0x0, 0xE, 0x4, 0x9, 0xB, 0x2, 0x1, 0x8, 0x3, 0x7, 0x5, 0xC, 0x6],
]
S8 = [0x8, 0x7, 0xE, 0x5, 0xF, 0xD, 0x0, 0x6, 0xB, 0xC, 0x9, 0xA, 0x2, 0x4, 0x1, 0x3]
S9 = [0xB, 0x5, 0xF, 0x0, 0x7, 0x2, 0x9, 0xD, 0x4, 0x8, 0x1, 0xC, 0xE, 0xA, 0x3, 0x6]

# output nibble i is taken from input nibble P[i]
P = [1, 3, 0, 2, 5, 7, 4, 6]
MASK32 = 0xFFFFFFFF
MASK80 = (1 << 80) - 1


def _rol32(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (32 - amount))) & MASK32


def _ror32(value: int, amount: int) -> int:
    return ((value >> amount) | (value << (32 - amount))) & MASK32


def _f(word: int, round_key: int) -> int:
    value = word ^ round_key
    out = 0
    for i, source in enumerate(P):
        nibble = (value >> (4 * source)) & 0xF
        out |= SBOX[source][nibble] << (4 * i)
    return out


def _key_schedule(key: bytes) -> list[int]:
    if len(key) != 10:
        raise ValueError("LBlock key must be 10 bytes")
    register = int.from_bytes(key, "big")
    round_keys = []
    for i in range(1, 33):
        round_keys.append((register >> 48) & MASK32)
        if i == 32:
            break
        register = ((register << 29) | (register >> 51)) & MASK80
        top_left = S9[(register >> 76) & 0xF]
        top_right = S8[(register >> 72) & 0xF]
        register = (register & ((1 << 72) - 1)) | (top_left << 76) | (top_right << 72)
        register ^= i << 46
        register &= MASK80
    return round_keys


class LblockCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 10

    def __init__(self, key: bytes):
        self.round_keys = _key_schedule(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("LBlock block must be 8 bytes")
        left = int.from_bytes(block[:4], "big")
        right = int.from_bytes(block[4:], "big")
        for round_key in self.round_keys:
            left, right = _f(left, round_key) ^ _rol32(right, 8), left
        return right.to_bytes(4, "big") + left.to_bytes(4, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("LBlock block must be 8 bytes")
        left = int.from_bytes(block[4:], "big")
        right = int.from_bytes(block[:4], "big")
        for round_key in reversed(self.round_keys):
            left, right = right, _ror32(left ^ _f(right, round_key), 8)
        return left.to_bytes(4, "big") + right.to_bytes(4, "big")
