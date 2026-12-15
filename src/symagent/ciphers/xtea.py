"""Reference implementation of XTEA (eXtended TEA).

XTEA is a 64-bit block cipher with a 128-bit key.  It performs 64 Feistel
rounds (32 cycles) and uses a more careful key schedule than TEA.  This
implementation uses big-endian word packing.
"""

from __future__ import annotations

from .base import BlockCipher

DELTA = 0x9E3779B9
MASK32 = 0xFFFFFFFF


class XteaCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes):
        if len(key) != self.key_bytes:
            raise ValueError("XTEA requires a 16-byte key")
        self.k = [int.from_bytes(key[i:i + 4], "big") for i in range(0, 16, 4)]

    def _encrypt_words(self, v0: int, v1: int, cycles: int = 32) -> tuple[int, int]:
        total = 0
        for _ in range(max(0, min(int(cycles), 32))):
            v0 = (v0 + ((((((v1 << 4) & MASK32) ^ (v1 >> 5)) + v1) & MASK32) ^ ((total + self.k[total & 3]) & MASK32))) & MASK32
            total = (total + DELTA) & MASK32
            v1 = (v1 + ((((((v0 << 4) & MASK32) ^ (v0 >> 5)) + v0) & MASK32) ^ ((total + self.k[(total >> 11) & 3]) & MASK32))) & MASK32
        return v0, v1

    def _decrypt_words(self, v0: int, v1: int) -> tuple[int, int]:
        total = (DELTA * 32) & MASK32
        for _ in range(32):
            v1 = (v1 - ((((((v0 << 4) & MASK32) ^ (v0 >> 5)) + v0) & MASK32) ^ ((total + self.k[(total >> 11) & 3]) & MASK32))) & MASK32
            total = (total - DELTA) & MASK32
            v0 = (v0 - ((((((v1 << 4) & MASK32) ^ (v1 >> 5)) + v1) & MASK32) ^ ((total + self.k[total & 3]) & MASK32))) & MASK32
        return v0, v1

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("XTEA operates on 8-byte blocks")
        v0 = int.from_bytes(block[:4], "big")
        v1 = int.from_bytes(block[4:], "big")
        v0, v1 = self._encrypt_words(v0, v1)
        return v0.to_bytes(4, "big") + v1.to_bytes(4, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("XTEA operates on 8-byte blocks")
        v0 = int.from_bytes(block[:4], "big")
        v1 = int.from_bytes(block[4:], "big")
        v0, v1 = self._decrypt_words(v0, v1)
        return v0.to_bytes(4, "big") + v1.to_bytes(4, "big")
