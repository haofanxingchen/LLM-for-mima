"""Reference implementation of the SIMON family (NSA, 2013)."""

from __future__ import annotations

import re

from .base import BlockCipher

# (word_bits, key_words) -> (rounds, z sequence index)
SIMON_PARAMS = {
    (16, 4): (32, 0),
    (24, 3): (36, 0),
    (24, 4): (36, 1),
    (32, 3): (42, 2),
    (32, 4): (44, 3),
    (48, 2): (52, 2),
    (48, 3): (54, 3),
    (64, 2): (68, 2),
    (64, 3): (69, 3),
    (64, 4): (72, 4),
}

Z_SEQUENCES = {
    0: "11111010001001010110000111001101111101000100101011000011100110",
    1: "10001110111110010011000010110101000111011111001001100001011010",
    2: "10101111011100000011010010011000101000010001111110010110110011",
    3: "11011011101011000110010111100000010010001010011100110100001111",
    4: "11010001111001101011011000100000010111000011001010010011101111",
}


def parse_variant(variant: str) -> tuple[int, int]:
    m = re.search(r"SIMON(\d+)/(\d+)", variant.replace(" ", ""), re.I)
    if not m:
        raise ValueError(f"cannot parse SIMON variant: {variant}")
    return int(m.group(1)), int(m.group(2))


class SimonCipher(BlockCipher):
    def __init__(self, key: bytes, word_bits: int, rounds: int | None = None, z_index: int | None = None):
        self.w = word_bits
        self.word_bytes = word_bits // 8
        self.block_bytes = 2 * self.word_bytes
        self.key_bytes = len(key)
        self.m = self.key_bytes // self.word_bytes
        if self.m not in (2, 3, 4):
            raise ValueError("SIMON key must contain 2, 3 or 4 key words")
        if len(key) != self.m * self.word_bytes:
            raise ValueError("SIMON key length is not a multiple of the word size")
        default_rounds, default_z = SIMON_PARAMS[(word_bits, self.m)]
        self.rounds = rounds or default_rounds
        self.z = Z_SEQUENCES[z_index if z_index is not None else default_z]
        self.mask = (1 << word_bits) - 1
        self.c = self.mask ^ 3
        self.round_keys = self._key_schedule(int.from_bytes(key, "big"))

    def _ror(self, x: int, n: int) -> int:
        return ((x >> n) | (x << (self.w - n))) & self.mask

    def _rol(self, x: int, n: int) -> int:
        return ((x << n) | (x >> (self.w - n))) & self.mask

    def _f(self, x: int) -> int:
        return (self._rol(x, 1) & self._rol(x, 8)) ^ self._rol(x, 2)

    def _key_schedule(self, key_int: int) -> list[int]:
        # K[0] is the least significant word of the key bit string.
        k = [(key_int >> (self.w * i)) & self.mask for i in range(self.m)]
        for i in range(self.rounds - self.m):
            if self.m == 2:
                tmp = self._ror(k[i + 1], 3) ^ k[i]
            elif self.m == 3:
                tmp = self._ror(k[i + 2], 3) ^ k[i]
            else:
                tmp = self._ror(k[i + 3], 3) ^ k[i + 1]
            bit = int(self.z[i % 62])
            nxt = self.c ^ bit ^ k[i] ^ tmp ^ self._ror(tmp, 1)
            k.append(nxt & self.mask)
        return k

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"SIMON block must be {self.block_bytes} bytes")
        x = int.from_bytes(block[: self.word_bytes], "big")
        y = int.from_bytes(block[self.word_bytes :], "big")
        for i in range(self.rounds):
            x, y = (y ^ self._f(x) ^ self.round_keys[i]) & self.mask, x
        return x.to_bytes(self.word_bytes, "big") + y.to_bytes(self.word_bytes, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"SIMON block must be {self.block_bytes} bytes")
        x = int.from_bytes(block[: self.word_bytes], "big")
        y = int.from_bytes(block[self.word_bytes :], "big")
        for i in range(self.rounds - 1, -1, -1):
            x, y = y, (x ^ self._f(y) ^ self.round_keys[i]) & self.mask
        return x.to_bytes(self.word_bytes, "big") + y.to_bytes(self.word_bytes, "big")


def simon_from_variant(variant: str, key: bytes) -> SimonCipher:
    block_bits, key_bits = parse_variant(variant)
    return SimonCipher(key, word_bits=block_bits // 2)
