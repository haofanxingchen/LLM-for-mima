"""Reference implementation of CRAFT-64/128.

CRAFT is a 64-bit tweakable block cipher with a 128-bit key and a 64-bit
tweak.  The implementation follows the ToSC 2019 reference description.
"""

from __future__ import annotations

from .base import BlockCipher

SBOX = [0xC, 0xA, 0xD, 0x3, 0xE, 0xB, 0xF, 0x7, 0x8, 0x9, 0x1, 0x5, 0x0, 0x2, 0x4, 0x6]
P = [0xF, 0xC, 0xD, 0xE, 0xA, 0x9, 0x8, 0xB, 0x6, 0x5, 0x4, 0x7, 0x1, 0x2, 0x3, 0x0]
Q = [0xC, 0xA, 0xF, 0x5, 0xE, 0x8, 0x9, 0x2, 0xB, 0x3, 0x7, 0x4, 0x6, 0x0, 0x1, 0xD]
RC3 = [
    0x1, 0x4, 0x2, 0x5, 0x6, 0x7, 0x3, 0x1, 0x4, 0x2, 0x5, 0x6, 0x7, 0x3, 0x1, 0x4,
    0x2, 0x5, 0x6, 0x7, 0x3, 0x1, 0x4, 0x2, 0x5, 0x6, 0x7, 0x3, 0x1, 0x4, 0x2, 0x5,
]
RC4 = [
    0x1, 0x8, 0x4, 0x2, 0x9, 0xC, 0x6, 0xB, 0x5, 0xA, 0xD, 0xE, 0xF, 0x7, 0x3, 0x1,
    0x8, 0x4, 0x2, 0x9, 0xC, 0x6, 0xB, 0x5, 0xA, 0xD, 0xE, 0xF, 0x7, 0x3, 0x1, 0x8,
]


def _nibbles(data: bytes) -> list[int]:
    out = []
    for byte in data:
        out.extend([byte >> 4, byte & 0xF])
    return out


def _pack(nibbles: list[int]) -> bytes:
    return bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, 16, 2))


def _mix_column(state: list[int]) -> None:
    for i in range(4):
        state[i] ^= state[i + 8] ^ state[i + 12]
        state[i + 4] ^= state[i + 12]


def _add_constants(state: list[int], round_no: int) -> None:
    state[4] ^= RC4[round_no]
    state[5] ^= RC3[round_no]


def _add_tweakey(state: list[int], tweakey: list[list[int]], round_no: int) -> None:
    row = tweakey[round_no % 4]
    for i in range(16):
        state[i] ^= row[i]


def _permutation(state: list[int]) -> None:
    temp = [0] * 16
    for i in range(16):
        temp[P[i]] = state[i]
    for i in range(16):
        state[i] = SBOX[temp[i]]


class CraftCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, tweak: bytes = b"\x00" * 8):
        if len(key) != 16:
            raise ValueError("CRAFT key must be 16 bytes")
        if len(tweak) != 8:
            raise ValueError("CRAFT tweak must be 8 bytes")
        key_nibbles = _nibbles(key)
        tweak_nibbles = _nibbles(tweak)
        self.tweakey = [[0] * 16 for _ in range(4)]
        for i in range(16):
            self.tweakey[0][i] = key_nibbles[i] ^ tweak_nibbles[i]
            self.tweakey[1][i] = key_nibbles[16 + i] ^ tweak_nibbles[i]
            self.tweakey[2][i] = key_nibbles[i] ^ tweak_nibbles[Q[i]]
            self.tweakey[3][i] = key_nibbles[16 + i] ^ tweak_nibbles[Q[i]]

        self.decrypt_tweakey = [row[:] for row in self.tweakey]
        for row in self.decrypt_tweakey:
            _mix_column(row)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("CRAFT block must be 8 bytes")
        state = _nibbles(block)
        for round_no in range(32):
            _mix_column(state)
            _add_constants(state, round_no)
            _add_tweakey(state, self.tweakey, round_no)
            if round_no != 31:
                _permutation(state)
        return _pack(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("CRAFT block must be 8 bytes")
        state = _nibbles(block)
        for step in range(32):
            round_no = 31 - step
            _mix_column(state)
            _add_constants(state, round_no)
            _add_tweakey(state, self.decrypt_tweakey, round_no)
            if step != 31:
                _permutation(state)
        return _pack(state)
