"""Reference implementation of MIDORI-64.

MIDORI-64 is a 64-bit SPN block cipher with a 128-bit key and 16 rounds.
The implementation follows the ASIACRYPT 2015 specification.  Only the
64-bit variant is implemented here; MIDORI-128 uses different 8-bit
S-boxes and a different linear layer.
"""

from __future__ import annotations

from .base import BlockCipher

SBOX = [0xC, 0xA, 0xD, 0x3, 0xE, 0xB, 0xF, 0x7, 0x8, 0x9, 0x1, 0x5, 0x0, 0x2, 0x4, 0x6]
SBOX_INV = [0] * 16
for _i, _value in enumerate(SBOX):
    SBOX_INV[_value] = _i
SHUFFLE = [0, 10, 5, 15, 14, 4, 11, 1, 9, 3, 12, 6, 7, 13, 2, 8]
BETA = [
    0x15B3, 0x78C0, 0xA435, 0x6213, 0x104F, 0xD170, 0x0266, 0x0BCC,
    0x9481, 0x40B8, 0x7197, 0x228E, 0x5130, 0xF8CA, 0xDF90, 0x7C81,
]


def _nibbles(data: bytes) -> list[int]:
    out = []
    for byte in data:
        out.extend([byte >> 4, byte & 0xF])
    return out


def _pack(nibbles: list[int]) -> bytes:
    return bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, 16, 2))


def _mix_columns(state: list[int]) -> None:
    for row in range(4):
        base = 4 * row
        a, b, c, d = state[base:base + 4]
        state[base] = b ^ c ^ d
        state[base + 1] = a ^ c ^ d
        state[base + 2] = a ^ b ^ d
        state[base + 3] = a ^ b ^ c


def _shuffle(state: list[int]) -> list[int]:
    return [state[SHUFFLE[i]] for i in range(16)]


def _inv_shuffle(state: list[int]) -> list[int]:
    out = [0] * 16
    for i in range(16):
        out[SHUFFLE[i]] = state[i]
    return out


class Midori64Cipher(BlockCipher):
    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("MIDORI-64 key must be 16 bytes")
        nibbles = _nibbles(key)
        self.k0 = nibbles[:16]
        self.k1 = nibbles[16:]
        self.wk = [a ^ b for a, b in zip(self.k0, self.k1)]

    def _add_round_key(self, state: list[int], round_no: int) -> None:
        base = self.k0 if round_no % 2 == 0 else self.k1
        alpha = BETA[round_no]
        for i in range(16):
            state[i] ^= base[i] ^ ((alpha >> (15 - i)) & 1)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("MIDORI-64 block must be 8 bytes")
        state = [a ^ b for a, b in zip(_nibbles(block), self.wk)]
        for round_no in range(15):
            state = [SBOX[x] for x in state]
            state = _shuffle(state)
            _mix_columns(state)
            self._add_round_key(state, round_no)
        state = [SBOX[x] for x in state]
        state = [a ^ b for a, b in zip(state, self.wk)]
        return _pack(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("MIDORI-64 block must be 8 bytes")
        state = [a ^ b for a, b in zip(_nibbles(block), self.wk)]
        state = [SBOX_INV[x] for x in state]
        for round_no in range(14, -1, -1):
            self._add_round_key(state, round_no)
            _mix_columns(state)
            state = _inv_shuffle(state)
            state = [SBOX_INV[x] for x in state]
        state = [a ^ b for a, b in zip(state, self.wk)]
        return _pack(state)
