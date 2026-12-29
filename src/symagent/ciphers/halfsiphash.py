"""HalfSipHash-2-4 (32-Bit ARX Short-Input PRF — Aumasson & Bernstein reference C specification).

Uses a 64-bit key (k0, k1), four 32-bit state words (v0, v1, v2, v3) initialized with
(k0, k1, 0x6c796765 ^ k0, 0x74656462 ^ k1), rotations (5, 8, 16, 7, 13, 16), c=2, d=4.
"""
from __future__ import annotations

import struct
from typing import Optional

_M32 = 0xFFFFFFFF


def _rotl32(x: int, b: int) -> int:
    return ((x << b) | (x >> (32 - b))) & _M32


def _half_sipround(v0: int, v1: int, v2: int, v3: int) -> tuple[int, int, int, int]:
    v0 = (v0 + v1) & _M32
    v1 = _rotl32(v1, 5) ^ v0
    v0 = _rotl32(v0, 16)
    v2 = (v2 + v3) & _M32
    v3 = _rotl32(v3, 8) ^ v2
    v0 = (v0 + v3) & _M32
    v3 = _rotl32(v3, 7) ^ v0
    v2 = (v2 + v1) & _M32
    v1 = _rotl32(v1, 13) ^ v2
    v2 = _rotl32(v2, 16)
    return v0, v1, v2, v3


def halfsiphash_2_4(key: bytes, msg: bytes, *, out_len: int = 4) -> bytes:
    """Compute HalfSipHash-2-4 (4-byte or 8-byte little-endian output)."""
    if len(key) != 8:
        raise ValueError("HalfSipHash requires an 8-byte (64-bit) key")
    if out_len not in (4, 8):
        raise ValueError("HalfSipHash out_len must be 4 or 8")
    k0, k1 = struct.unpack("<2I", key)
    v0 = k0
    v1 = k1
    v2 = 0x6C796765 ^ k0
    v3 = 0x74656462 ^ k1
    if out_len == 8:
        v1 ^= 0xEE

    n = len(msg)
    full = (n // 4) * 4
    for off in range(0, full, 4):
        m = struct.unpack_from("<I", msg, off)[0]
        v3 ^= m
        for _ in range(2):
            v0, v1, v2, v3 = _half_sipround(v0, v1, v2, v3)
        v0 ^= m

    b = (n & 0xFF) << 24
    rem = msg[full:]
    for i, byte in enumerate(rem):
        b |= byte << (8 * i)
    v3 ^= b
    for _ in range(2):
        v0, v1, v2, v3 = _half_sipround(v0, v1, v2, v3)
    v0 ^= b

    v2 ^= 0xEE if out_len == 8 else 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _half_sipround(v0, v1, v2, v3)
    h0 = (v1 ^ v3) & _M32
    if out_len == 4:
        return struct.pack("<I", h0)
    v1 ^= 0xDD
    for _ in range(4):
        v0, v1, v2, v3 = _half_sipround(v0, v1, v2, v3)
    h1 = (v1 ^ v3) & _M32
    return struct.pack("<2I", h0, h1)


class HalfSipHashCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._variant = variant or "HalfSipHash-2-4"
        self._out_len = 8 if "64" in self._variant else 4

    def digest(self, data: bytes) -> bytes:
        return halfsiphash_2_4(self._key, data, out_len=self._out_len)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
