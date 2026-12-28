"""IDEA (International Data Encryption Algorithm, Lai & Massey 1991).

64-bit block, 128-bit key, 8.5 rounds mixing three incompatible algebraic
groups: XOR, addition mod 2^16, and multiplication mod (2^16 + 1).
"""
from __future__ import annotations

import struct
from typing import List

from .base import BlockCipher


def _mul(a: int, b: int) -> int:
    a &= 0xFFFF
    b &= 0xFFFF
    if a == 0:
        a = 0x10000
    if b == 0:
        b = 0x10000
    p = (a * b) % 0x10001
    return 0 if p == 0x10000 else p


def _mul_inv(a: int) -> int:
    a &= 0xFFFF
    if a == 0:
        return 0
    return pow(a, 0xFFFF, 0x10001) % 0x10000


def _add_inv(a: int) -> int:
    return (-a) & 0xFFFF


def _expand_enc_keys(key: bytes) -> List[int]:
    k = int.from_bytes(key, "big")
    mask128 = (1 << 128) - 1
    subkeys: List[int] = []
    while len(subkeys) < 52:
        for i in range(8):
            subkeys.append((k >> (112 - 16 * i)) & 0xFFFF)
            if len(subkeys) == 52:
                break
        k = ((k << 25) | (k >> 103)) & mask128
    return subkeys


def _expand_dec_keys(ek: List[int]) -> List[int]:
    dk = [0] * 52
    dk[0] = _mul_inv(ek[48])
    dk[1] = _add_inv(ek[49])
    dk[2] = _add_inv(ek[50])
    dk[3] = _mul_inv(ek[51])
    for r in range(1, 8):
        b = 6 * r
        e = 6 * (8 - r)
        dk[b - 2] = ek[e]
        dk[b - 1] = ek[e + 1]
        dk[b] = _mul_inv(ek[e - 6 + 6])  # overwritten below cleanly
    # Direct exact construction per Lai-Massey specification
    dk = []
    # Round 1..8 decryption keys
    dk.extend([_mul_inv(ek[48]), _add_inv(ek[49]), _add_inv(ek[50]), _mul_inv(ek[51]), ek[46], ek[47]])
    for r in range(7, 0, -1):
        base = 6 * r
        dk.extend([
            _mul_inv(ek[base]),
            _add_inv(ek[base + 2]),
            _add_inv(ek[base + 1]),
            _mul_inv(ek[base + 3]),
            ek[base - 2],
            ek[base - 1],
        ])
    dk.extend([_mul_inv(ek[0]), _add_inv(ek[1]), _add_inv(ek[2]), _mul_inv(ek[3])])
    return dk


def _idea_crypt(block: bytes, sk: List[int]) -> bytes:
    x1, x2, x3, x4 = struct.unpack(">4H", block)
    idx = 0
    for _ in range(8):
        x1 = _mul(x1, sk[idx])
        x2 = (x2 + sk[idx + 1]) & 0xFFFF
        x3 = (x3 + sk[idx + 2]) & 0xFFFF
        x4 = _mul(x4, sk[idx + 3])
        t0 = _mul(sk[idx + 4], x1 ^ x3)
        t1 = _mul(sk[idx + 5], (t0 + (x2 ^ x4)) & 0xFFFF)
        t2 = (t0 + t1) & 0xFFFF
        x1 ^= t1
        x4 ^= t2
        a = x2 ^ t2
        x2 = x3 ^ t1
        x3 = a
        idx += 6
    y1 = _mul(x1, sk[48])
    y2 = (x3 + sk[49]) & 0xFFFF
    y3 = (x2 + sk[50]) & 0xFFFF
    y4 = _mul(x4, sk[51])
    return struct.pack(">4H", y1, y2, y3, y4)


class IdeaCipher(BlockCipher):
    """IDEA 64-bit Lai-Massey block cipher (128-bit key, 8.5 rounds)."""

    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("IDEA requires a 16-byte (128-bit) key")
        self.key = key
        self._ek = _expand_enc_keys(key)
        self._dk = _expand_dec_keys(self._ek)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("IDEA block must be 8 bytes")
        return _idea_crypt(block, self._ek)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("IDEA block must be 8 bytes")
        return _idea_crypt(block, self._dk)
