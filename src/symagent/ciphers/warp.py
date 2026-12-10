"""Reference implementation of WARP-128.

WARP is a 128-bit block cipher with a 128-bit key and a 32-branch
type-2 generalized Feistel structure.  The implementation follows the
SAC 2020 reference code.
"""

from __future__ import annotations

from .base import BlockCipher

SBOX = [0xC, 0xA, 0xD, 0x3, 0xE, 0xB, 0xF, 0x7, 0x8, 0x9, 0x1, 0x5, 0x0, 0x2, 0x4, 0x6]
PERM = [
    31, 6, 29, 14, 1, 12, 21, 8, 27, 2, 3, 0, 25, 4, 23, 10,
    15, 22, 13, 30, 17, 28, 5, 24, 11, 18, 19, 16, 9, 20, 7, 26,
]
PERM_INV = [0] * 32
for _i, _value in enumerate(PERM):
    PERM_INV[_value] = _i

RC0 = [
    0x0, 0x0, 0x1, 0x3, 0x7, 0xF, 0xF, 0xF, 0xE, 0xD, 0xA, 0x5, 0xA, 0x5, 0xB, 0x6,
    0xC, 0x9, 0x3, 0x6, 0xD, 0xB, 0x7, 0xE, 0xD, 0xB, 0x6, 0xD, 0xA, 0x4, 0x9, 0x2,
    0x4, 0x9, 0x3, 0x7, 0xE, 0xC, 0x8, 0x1, 0x2,
]
RC1 = [
    0x4, 0xC, 0xC, 0xC, 0xC, 0xC, 0x8, 0x4, 0x8, 0x4, 0x8, 0x4, 0xC, 0x8, 0x0, 0x4,
    0xC, 0x8, 0x4, 0xC, 0xC, 0x8, 0x4, 0xC, 0x8, 0x4, 0x8, 0x0, 0x4, 0x8, 0x0, 0x4,
    0xC, 0xC, 0x8, 0x0, 0x0, 0x4, 0x8, 0x4, 0xC,
]


def _nibbles(data: bytes) -> list[int]:
    out = []
    for byte in data:
        out.extend([byte >> 4, byte & 0xF])
    return out


def _pack(nibbles: list[int]) -> bytes:
    return bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, 32, 2))


def _sbox_key(state: list[int], key: list[int], round_no: int) -> None:
    base = (round_no % 2) * 16
    for i in range(16):
        state[2 * i + 1] ^= SBOX[state[2 * i]] ^ key[base + i]


class WarpCipher(BlockCipher):
    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("WARP key must be 16 bytes")
        self.key = _nibbles(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("WARP block must be 16 bytes")
        state = _nibbles(block)
        for round_no in range(40):
            _sbox_key(state, self.key, round_no)
            state[1] ^= RC0[round_no]
            state[3] ^= RC1[round_no]
            temp = state[:]
            for i in range(32):
                state[PERM[i]] = temp[i]
        _sbox_key(state, self.key, 40)
        state[1] ^= RC0[40]
        state[3] ^= RC1[40]
        return _pack(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("WARP block must be 16 bytes")
        state = _nibbles(block)
        state[1] ^= RC0[40]
        state[3] ^= RC1[40]
        _sbox_key(state, self.key, 40)
        for round_no in range(39, -1, -1):
            temp = state[:]
            for i in range(32):
                state[i] = temp[PERM[i]]
            state[1] ^= RC0[round_no]
            state[3] ^= RC1[round_no]
            _sbox_key(state, self.key, round_no)
        return _pack(state)
