"""Reference implementation of the Alzette ARX box.

Alzette is the 64-bit ARX box used in the SPARKLE permutation.  It is
parameterised by a 32-bit constant c and consists of four ARX rounds.
The implementation follows Algorithm 2.4 of the SPARKLE specification.
"""

from __future__ import annotations

from .base import BlockCipher

MASK32 = 0xFFFFFFFF


def _ror(value: int, amount: int) -> int:
    if amount == 0:
        return value & MASK32
    return ((value >> amount) | (value << (32 - amount))) & MASK32


def _rounds() -> list[tuple[int, int]]:
    return [(31, 24), (17, 17), (0, 31), (24, 16)]


class AlzetteCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 4

    def __init__(self, key: bytes):
        if len(key) != 4:
            raise ValueError("Alzette constant must be 4 bytes")
        self.constant = int.from_bytes(key, "big")

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Alzette block must be 8 bytes")
        x = int.from_bytes(block[:4], "big")
        y = int.from_bytes(block[4:], "big")
        for rotate_y, rotate_x in _rounds():
            x = (x + _ror(y, rotate_y)) & MASK32
            y ^= _ror(x, rotate_x)
            x ^= self.constant
        return x.to_bytes(4, "big") + y.to_bytes(4, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Alzette block must be 8 bytes")
        x = int.from_bytes(block[:4], "big")
        y = int.from_bytes(block[4:], "big")
        for rotate_y, rotate_x in reversed(_rounds()):
            x ^= self.constant
            y ^= _ror(x, rotate_x)
            x = (x - _ror(y, rotate_y)) & MASK32
        return x.to_bytes(4, "big") + y.to_bytes(4, "big")
