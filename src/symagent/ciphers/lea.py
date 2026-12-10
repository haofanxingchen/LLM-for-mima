"""Reference implementation of LEA (Lightweight Encryption Algorithm).

LEA is a 128-bit ARX block cipher with 128/192/256-bit keys and 24/28/32
rounds.  Word packing follows the official test vectors: 32-bit words are
little-endian inside each 128-bit block/key.
"""

from __future__ import annotations

from .base import BlockCipher

MASK32 = 0xFFFFFFFF
DELTA = [
    0xC3EFE9DB, 0x44626B02, 0x79E27C8A, 0x78DF30EC,
    0x715EA49E, 0xC785DA0A, 0xE04EF22A, 0xE5C40957,
]
ROTATIONS = [1, 3, 6, 11, 13, 17]
ROUNDS = {16: 24, 24: 28, 32: 32}


def _rol(x: int, n: int) -> int:
    n %= 32
    return ((x << n) | (x >> (32 - n))) & MASK32


def _ror(x: int, n: int) -> int:
    n %= 32
    return ((x >> n) | (x << (32 - n))) & MASK32


def _words(data: bytes) -> list[int]:
    return [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]


def _pack(words: list[int]) -> bytes:
    return b"".join(word.to_bytes(4, "little") for word in words)


def key_schedule(key: bytes) -> list[int]:
    if len(key) not in ROUNDS:
        raise ValueError("LEA key must be 16, 24 or 32 bytes")
    n = len(key) // 4
    rounds = ROUNDS[len(key)]
    t = _words(key)
    rk: list[int] = []
    for i in range(rounds):
        if n == 8:
            base = (6 * i) % 8
            for j in range(6):
                idx = (base + j) % 8
                t[idx] = _rol((t[idx] + _rol(DELTA[i % 8], i + j)) & MASK32, ROTATIONS[j])
            rk.extend(t[(base + j) % 8] for j in range(6))
        else:
            for j in range(n):
                t[j] = _rol((t[j] + _rol(DELTA[i % n], i + j)) & MASK32, ROTATIONS[j])
            if n == 4:
                rk.extend([t[0], t[1], t[2], t[1], t[3], t[1]])
            else:
                rk.extend(t)
    return rk


class LeaCipher(BlockCipher):
    block_bytes = 16

    def __init__(self, key: bytes):
        if len(key) not in ROUNDS:
            raise ValueError("LEA key must be 16, 24 or 32 bytes")
        self.key_bytes = len(key)
        self.rounds = ROUNDS[len(key)]
        self.round_keys = key_schedule(key)

    def _encrypt_words(self, words: list[int]) -> list[int]:
        x = list(words)
        for i in range(self.rounds):
            k = self.round_keys[6 * i:6 * i + 6]
            x = [
                _rol(((x[0] ^ k[0]) + (x[1] ^ k[1])) & MASK32, 9),
                _ror(((x[1] ^ k[2]) + (x[2] ^ k[3])) & MASK32, 5),
                _ror(((x[2] ^ k[4]) + (x[3] ^ k[5])) & MASK32, 3),
                x[0],
            ]
        return x

    def _decrypt_words(self, words: list[int]) -> list[int]:
        x = list(words)
        for i in range(self.rounds - 1, -1, -1):
            k = self.round_keys[6 * i:6 * i + 6]
            b0 = x[3]
            b1 = ((_ror(x[0], 9) - (b0 ^ k[0])) & MASK32) ^ k[1]
            b2 = ((_rol(x[1], 5) - (b1 ^ k[2])) & MASK32) ^ k[3]
            b3 = ((_rol(x[2], 3) - (b2 ^ k[4])) & MASK32) ^ k[5]
            x = [b0, b1, b2, b3]
        return x

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("LEA block must be 16 bytes")
        return _pack(self._encrypt_words(_words(block)))

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("LEA block must be 16 bytes")
        return _pack(self._decrypt_words(_words(block)))
