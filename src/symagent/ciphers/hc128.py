"""HC-128 stream cipher reference implementation (eSTREAM Software Portfolio Winner).

Designed by Hongjun Wu (FSE 2004 / eSTREAM Final Portfolio):
- 128-bit key, 128-bit IV, two dynamic 512 x 32-bit lookup tables P and Q
- 1024-step silent initialization followed by 32-bit little-endian keystream words
- Exact eSTREAM HC-128 Appendix B.2 official KAT compliance.
"""
from __future__ import annotations

import struct
from typing import List, Optional

MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _f1(x: int) -> int:
    return _rotr32(x, 7) ^ _rotr32(x, 18) ^ (x >> 3)


def _f2(x: int) -> int:
    return _rotr32(x, 17) ^ _rotr32(x, 19) ^ (x >> 10)


class Hc128Cipher:
    """HC-128 eSTREAM Software Portfolio Winner stream cipher (16B key, 16B IV)."""

    key_bytes = 16
    iv_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("HC-128 requires a 16-byte (128-bit) key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "HC-128"
        self._p: List[int] = [0] * 512
        self._q: List[int] = [0] * 512
        self._step_cnt = 0
        self._init_tables()

    def _g1(self, x: int, y: int, z: int) -> int:
        return ((_rotr32(x, 10) ^ _rotr32(z, 23)) + _rotr32(y, 8)) & MASK32

    def _g2(self, x: int, y: int, z: int) -> int:
        return ((_rotr32(x, 22) ^ _rotr32(z, 9)) + _rotr32(y, 24)) & MASK32

    def _h1(self, x: int) -> int:
        return (self._q[x & 0xFF] + self._q[256 + ((x >> 16) & 0xFF)]) & MASK32

    def _h2(self, x: int) -> int:
        return (self._p[x & 0xFF] + self._p[256 + ((x >> 16) & 0xFF)]) & MASK32

    def _init_tables(self) -> None:
        k_words = list(struct.unpack("<4I", self.key))
        iv_words = list(struct.unpack("<4I", self.nonce))
        w = [0] * 1280
        for i in range(4):
            w[i] = k_words[i]
            w[i + 4] = k_words[i]
            w[i + 8] = iv_words[i]
            w[i + 12] = iv_words[i]
        for i in range(16, 1280):
            w[i] = (_f2(w[i - 2]) + w[i - 7] + _f1(w[i - 15]) + w[i - 16] + i) & MASK32
        self._p = w[256:768]
        self._q = w[768:1280]
        # 1024-step initialization (overwrite P and Q directly with output)
        for i in range(512):
            self._p[i] = (
                self._p[i] + self._g1(self._p[(i - 3) & 511], self._p[(i - 10) & 511], self._p[(i - 511) & 511])
            ) & MASK32
            self._p[i] ^= self._h1(self._p[(i - 12) & 511])
        for i in range(512):
            self._q[i] = (
                self._q[i] + self._g2(self._q[(i - 3) & 511], self._q[(i - 10) & 511], self._q[(i - 511) & 511])
            ) & MASK32
            self._q[i] ^= self._h2(self._q[(i - 12) & 511])
        self._step_cnt = 0

    def _next_word(self) -> int:
        j = self._step_cnt & 511
        if (self._step_cnt & 1023) < 512:
            self._p[j] = (
                self._p[j] + self._g1(self._p[(j - 3) & 511], self._p[(j - 10) & 511], self._p[(j - 511) & 511])
            ) & MASK32
            out = self._h1(self._p[(j - 12) & 511]) ^ self._p[j]
        else:
            self._q[j] = (
                self._q[j] + self._g2(self._q[(j - 3) & 511], self._q[(j - 10) & 511], self._q[(j - 511) & 511])
            ) & MASK32
            out = self._h2(self._q[(j - 12) & 511]) ^ self._q[j]
        self._step_cnt = (self._step_cnt + 1) & 1023
        return out & MASK32

    def keystream(self, nbytes: int) -> bytes:
        c = Hc128Cipher(self.key, self.nonce, variant=self.variant)
        out = bytearray()
        while len(out) < nbytes:
            out.extend(struct.pack("<I", c._next_word()))
        return bytes(out[:nbytes])

    def keystream_words(self, nwords: int) -> List[int]:
        c = Hc128Cipher(self.key, self.nonce, variant=self.variant)
        return [c._next_word() for _ in range(nwords)]

    def encrypt(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    decrypt = encrypt

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt(bytes.fromhex(pt_hex)).hex()

    decrypt_hex = encrypt_hex
