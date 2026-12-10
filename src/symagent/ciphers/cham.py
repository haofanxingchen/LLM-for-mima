"""Reference implementation of the CHAM family.

CHAM is a 4-branch ARX generalized Feistel cipher:
CHAM-64/128, CHAM-128/128 and CHAM-128/256.  Word packing follows the
published test vectors: words are little-endian inside the block/key.
"""

from __future__ import annotations

from .base import BlockCipher

PARAMS = {
    64: {"w": 16, "rounds": 80, "key_words": 8},
    128: {"w": 32, "rounds": 80, "key_words": 4},
    256: {"w": 32, "rounds": 96, "key_words": 8},
}


def _rol(x: int, n: int, bits: int) -> int:
    n %= bits
    mask = (1 << bits) - 1
    return ((x << n) | (x >> (bits - n))) & mask


def _ror(x: int, n: int, bits: int) -> int:
    n %= bits
    mask = (1 << bits) - 1
    return ((x >> n) | (x << (bits - n))) & mask


def _words(data: bytes, bits: int) -> list[int]:
    size = bits // 8
    return [int.from_bytes(data[i:i + size], "little") for i in range(0, len(data), size)]


def _pack(words: list[int], bits: int) -> bytes:
    size = bits // 8
    return b"".join(word.to_bytes(size, "little") for word in words)


def _schedule(key: bytes, key_bits: int, w: int) -> list[int]:
    k = _words(key, w)
    n = len(k)
    rk = [0] * (2 * n)
    for i in range(n):
        rk[i] = k[i] ^ _rol(k[i], 1, w) ^ _rol(k[i], 8, w)
        rk[(i + n) ^ 1] = k[i] ^ _rol(k[i], 1, w) ^ _rol(k[i], 11, w)
    return rk


def _encrypt_words(x: list[int], rk: list[int], rounds: int, w: int) -> list[int]:
    mask = (1 << w) - 1
    for i in range(rounds):
        if i % 2 == 0:
            new = _rol(((x[0] ^ i) + (_rol(x[1], 1, w) ^ rk[i % len(rk)])) & mask, 8, w)
        else:
            new = _rol(((x[0] ^ i) + (_rol(x[1], 8, w) ^ rk[i % len(rk)])) & mask, 1, w)
        x = [x[1], x[2], x[3], new]
    return x


def _decrypt_words(x: list[int], rk: list[int], rounds: int, w: int) -> list[int]:
    mask = (1 << w) - 1
    for i in range(rounds - 1, -1, -1):
        y0, y1, y2, y3 = x
        if i % 2 == 0:
            temp = (_ror(y3, 8, w) - (_rol(y0, 1, w) ^ rk[i % len(rk)])) & mask
        else:
            temp = (_ror(y3, 1, w) - (_rol(y0, 8, w) ^ rk[i % len(rk)])) & mask
        x = [temp ^ i, y0, y1, y2]
    return x


class ChamCipher(BlockCipher):
    def __init__(self, key: bytes, variant: str | None = None):
        if len(key) not in (16, 32):
            raise ValueError("CHAM key must be 16 or 32 bytes")
        self.key_bits = len(key) * 8
        if self.key_bits not in PARAMS:
            raise ValueError("CHAM key must be 16 or 32 bytes")
        self.key_bytes = len(key)
        if variant and "64/128" in str(variant).replace(" ", ""):
            self.block_bits, self.w, self.rounds = 64, 16, 80
        elif variant and "128/128" in str(variant).replace(" ", ""):
            self.block_bits, self.w, self.rounds = 128, 32, 80
        elif variant and "128/256" in str(variant).replace(" ", ""):
            self.block_bits, self.w, self.rounds = 128, 32, 96
        elif self.key_bits == 256:
            self.block_bits, self.w, self.rounds = 128, 32, 96
        else:
            self.block_bits, self.w, self.rounds = 128, 32, 80
        self.block_bytes = self.block_bits // 8
        self.round_keys = _schedule(key, self.key_bits, self.w)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"CHAM block must be {self.block_bytes} bytes")
        x = _words(block, self.w)
        x = _encrypt_words(x, self.round_keys, self.rounds, self.w)
        return _pack(x, self.w)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"CHAM block must be {self.block_bytes} bytes")
        x = _words(block, self.w)
        x = _decrypt_words(x, self.round_keys, self.rounds, self.w)
        return _pack(x, self.w)
