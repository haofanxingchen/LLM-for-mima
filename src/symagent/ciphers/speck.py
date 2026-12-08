"""Reference implementation of the SPECK family (Beaulieu et al., 2013)."""

from __future__ import annotations

import re

from .base import BlockCipher

# (word_bits, key_words) -> total rounds, from the SPECK specification.
SPECK_ROUNDS = {
    (16, 4): 22,
    (24, 3): 22,
    (24, 4): 23,
    (32, 3): 26,
    (32, 4): 27,
    (48, 2): 28,
    (48, 3): 29,
    (64, 2): 32,
    (64, 3): 33,
    (64, 4): 34,
}
SPECK_ROT = {
    16: (7, 2),
    24: (8, 3),
    32: (8, 3),
    48: (8, 3),
    64: (8, 3),
}


def parse_variant(variant: str) -> tuple[int, int]:
    m = re.search(r"SPECK(\d+)/(\d+)", variant.replace(" ", ""), re.I)
    if not m:
        raise ValueError(f"cannot parse SPECK variant: {variant}")
    return int(m.group(1)), int(m.group(2))


class SpeckCipher(BlockCipher):
    def __init__(self, key: bytes, word_bits: int, rounds: int | None = None):
        if word_bits not in SPECK_ROT:
            raise ValueError(f"unsupported SPECK word size: {word_bits}")
        self.w = word_bits
        self.word_bytes = word_bits // 8
        self.block_bytes = 2 * self.word_bytes
        self.key_bytes = len(key)
        self.m = self.key_bytes // self.word_bytes
        if self.m not in (2, 3, 4):
            raise ValueError("SPECK key must contain 2, 3 or 4 key words")
        if len(key) != self.m * self.word_bytes:
            raise ValueError("SPECK key length is not a multiple of the word size")
        self.rounds = rounds or SPECK_ROUNDS[(word_bits, self.m)]
        self.alpha, self.beta = SPECK_ROT[word_bits]
        self.mask = (1 << word_bits) - 1
        self.round_keys = self._key_schedule(int.from_bytes(key, "big"))

    def _ror(self, x: int, n: int) -> int:
        return ((x >> n) | (x << (self.w - n))) & self.mask

    def _rol(self, x: int, n: int) -> int:
        return ((x << n) | (x >> (self.w - n))) & self.mask

    def _key_schedule(self, key_int: int) -> list[int]:
        # K[0] is the least significant word of the key bit string.
        k = [(key_int >> (self.w * i)) & self.mask for i in range(self.m)]
        l = k[1:]
        rk = [k[0]]
        for i in range(self.rounds - 1):
            new_l = ((rk[i] + self._ror(l[i], self.alpha)) & self.mask) ^ i
            l.append(new_l)
            rk.append(self._rol(rk[i], self.beta) ^ new_l)
        return rk

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"SPECK block must be {self.block_bytes} bytes")
        x = int.from_bytes(block[: self.word_bytes], "big")
        y = int.from_bytes(block[self.word_bytes :], "big")
        for i in range(self.rounds):
            x = (((self._ror(x, self.alpha) + y) & self.mask) ^ self.round_keys[i])
            y = self._rol(y, self.beta) ^ x
        return x.to_bytes(self.word_bytes, "big") + y.to_bytes(self.word_bytes, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"SPECK block must be {self.block_bytes} bytes")
        x = int.from_bytes(block[: self.word_bytes], "big")
        y = int.from_bytes(block[self.word_bytes :], "big")
        for i in range(self.rounds - 1, -1, -1):
            y = self._ror(y ^ x, self.beta)
            x = self._rol(((x ^ self.round_keys[i]) - y) & self.mask, self.alpha)
        return x.to_bytes(self.word_bytes, "big") + y.to_bytes(self.word_bytes, "big")


def speck_from_variant(variant: str, key: bytes) -> SpeckCipher:
    block_bits, key_bits = parse_variant(variant)
    word_bits = block_bits // 2
    return SpeckCipher(key, word_bits=word_bits)
