"""Reference implementation of GIFT-64.

The constants and bit permutation follow the GIFT specification and the
open-source URCA implementation (BSD-3-Clause).  This is a clarity-first
implementation used for test-vector verification and later analysis.
"""

from __future__ import annotations

from typing import List

from .base import BlockCipher

SBOX = [0x1, 0xA, 0x4, 0xC, 0x6, 0xF, 0x3, 0x9, 0x2, 0xD, 0xB, 0x7, 0x5, 0x0, 0x8, 0xE]
SBOX_INV = [0] * 16
for _i, _v in enumerate(SBOX):
    SBOX_INV[_v] = _i

KEY_PERMUTATION = (
    110, 111, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109,
    116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 112, 113, 114, 115,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
)

ROUND_CONSTANT_POSITIONS = (0, 40, 44, 48, 52, 56, 60)
KEY_POSITIONS = tuple(range(2, 64, 4)) + tuple(range(3, 64, 4))
ROUND_KEY_POSITIONS = tuple(range(96, 112)) + tuple(range(112, 128))


def _gen_gift_permutation(size: int = 64) -> tuple[int, ...]:
    base = tuple(
        4 * (i // 16) + size // 4 * ((3 * (i % 16 // 4) + i) % 4) + (i % 4)
        for i in range(size)
    )
    return tuple(size - 1 - p for p in reversed(base))


P_TABLE = _gen_gift_permutation(64)


def _round_constants(count: int = 40) -> List[List[int]]:
    c = [0, 0, 0, 0, 0, 1]
    out = []
    for _ in range(count):
        out.append([1, *c])
        c = [c[1], c[2], c[3], c[4], c[5], c[0] ^ c[1] ^ 1]
    return out


ROUND_CONSTANTS = _round_constants(40)


def _to_bits(value: int, n: int) -> List[int]:
    return [(value >> (n - 1 - i)) & 1 for i in range(n)]


def _from_bits(bits: List[int]) -> int:
    value = 0
    for b in bits:
        value = (value << 1) | (b & 1)
    return value


def p_layer(state: int) -> int:
    """Apply GIFT-64 PermBits to a 64-bit integer (MSB-first indexing)."""
    out = 0
    for i in range(64):
        if (state >> (63 - i)) & 1:
            out |= 1 << (63 - P_TABLE[i])
    return out


class GiftCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, rounds: int = 28):
        if len(key) != self.key_bytes:
            raise ValueError("GIFT-64 requires a 16-byte key")
        self.rounds = rounds
        self.key_bits = _to_bits(int.from_bytes(key, "big"), 128)
        self.round_keys = self._schedule(self.key_bits, rounds)

    @staticmethod
    def _schedule(key: List[int], rounds: int) -> List[List[int]]:
        keys = [list(key)]
        for _ in range(rounds):
            current = keys[-1]
            keys.append([current[KEY_PERMUTATION[j]] for j in range(128)])
        return keys[:rounds]

    @staticmethod
    def _sub(state: List[int]) -> None:
        for j in range(16):
            value = (
                (state[4 * j] << 3)
                | (state[4 * j + 1] << 2)
                | (state[4 * j + 2] << 1)
                | state[4 * j + 3]
            )
            out = SBOX[value]
            state[4 * j] = (out >> 3) & 1
            state[4 * j + 1] = (out >> 2) & 1
            state[4 * j + 2] = (out >> 1) & 1
            state[4 * j + 3] = out & 1

    @staticmethod
    def _sub_inv(state: List[int]) -> None:
        for j in range(16):
            value = (
                (state[4 * j] << 3)
                | (state[4 * j + 1] << 2)
                | (state[4 * j + 2] << 1)
                | state[4 * j + 3]
            )
            out = SBOX_INV[value]
            state[4 * j] = (out >> 3) & 1
            state[4 * j + 1] = (out >> 2) & 1
            state[4 * j + 2] = (out >> 1) & 1
            state[4 * j + 3] = out & 1

    @staticmethod
    def _perm(state: List[int]) -> List[int]:
        out = [0] * 64
        for i, b in enumerate(state):
            out[P_TABLE[i]] = b
        return out

    @staticmethod
    def _perm_inv(state: List[int]) -> List[int]:
        out = [0] * 64
        for i, p in enumerate(P_TABLE):
            out[i] = state[p]
        return out

    def _add_round_key(self, state: List[int], key: List[int]) -> None:
        for pos, key_pos in zip(KEY_POSITIONS, ROUND_KEY_POSITIONS):
            state[pos] ^= key[key_pos]

    def _add_round_constant(self, state: List[int], r: int) -> None:
        for pos, bit in zip(ROUND_CONSTANT_POSITIONS, ROUND_CONSTANTS[r]):
            state[pos] ^= bit

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("GIFT-64 operates on 8-byte blocks")
        state = _to_bits(int.from_bytes(block, "big"), 64)
        for r in range(self.rounds):
            self._sub(state)
            state = self._perm(state)
            self._add_round_key(state, self.round_keys[r])
            self._add_round_constant(state, r)
        return _from_bits(state).to_bytes(8, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("GIFT-64 operates on 8-byte blocks")
        state = _to_bits(int.from_bytes(block, "big"), 64)
        for r in reversed(range(self.rounds)):
            self._add_round_constant(state, r)
            self._add_round_key(state, self.round_keys[r])
            state = self._perm_inv(state)
            self._sub_inv(state)
        return _from_bits(state).to_bytes(8, "big")
