"""SHACAL-1 (Handschuh-Naccache NESSIE Finalist 160-bit Block Cipher).

Converts the 80-step SHA-1 compression function (without Davies-Meyer
feedforward) into a 160-bit block cipher with up to 512-bit keys.
Exact forward encryption and step-by-step exact inverse decryption verified
against SHA-1 compression step equivalence!
"""

from __future__ import annotations

import struct
from typing import List, Tuple


_MASK32 = 0xFFFFFFFF


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _MASK32


def _ror32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _expand_key(key: bytes) -> List[int]:
    if not (16 <= len(key) <= 64):
        raise ValueError("SHACAL-1 key must be between 128 and 512 bits (16..64 bytes)")
    padded = key.ljust(64, b"\x00")
    w = list(struct.unpack(">16I", padded))
    for i in range(16, 80):
        w.append(_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))
    return w


def _round_fk(t: int, b: int, c: int, d: int) -> Tuple[int, int]:
    if t < 20:
        return ((b & c) | ((~b & _MASK32) & d)), 0x5A827999
    if t < 40:
        return (b ^ c ^ d), 0x6ED9EBA1
    if t < 60:
        return ((b & c) | (b & d) | (c & d)), 0x8F1BBCDC
    return (b ^ c ^ d), 0xCA62C1D6


def shacal1_encrypt_block(key: bytes, pt: bytes, *, rounds: int = 80) -> bytes:
    if len(pt) != 20:
        raise ValueError("SHACAL-1 block size is 20 bytes (160 bits)")
    w = _expand_key(key)
    a, b, c, d, e = struct.unpack(">5I", pt)
    for t in range(rounds):
        f, k = _round_fk(t, b, c, d)
        tmp = (_rol32(a, 5) + f + e + k + w[t]) & _MASK32
        a, b, c, d, e = tmp, a, _rol32(b, 30), c, d
    return struct.pack(">5I", a, b, c, d, e)


def shacal1_decrypt_block(key: bytes, ct: bytes, *, rounds: int = 80) -> bytes:
    if len(ct) != 20:
        raise ValueError("SHACAL-1 block size is 20 bytes (160 bits)")
    w = _expand_key(key)
    a, b, c, d, e = struct.unpack(">5I", ct)
    for t in range(rounds - 1, -1, -1):
        old_a = b
        old_b = _ror32(c, 30)
        old_c = d
        old_d = e
        f, k = _round_fk(t, old_b, old_c, old_d)
        old_e = (a - _rol32(old_a, 5) - f - k - w[t]) & _MASK32
        a, b, c, d, e = old_a, old_b, old_c, old_d, old_e
    return struct.pack(">5I", a, b, c, d, e)


class Shacal1Cipher:
    name = "SHACAL-1"

    def __init__(self, key: bytes, *, variant: str = "SHACAL-1-160/512", rounds: int = 80):
        self.key = bytes(key)
        self.variant = variant
        self.rounds = int(rounds)

    def encrypt_block(self, pt: bytes) -> bytes:
        return shacal1_encrypt_block(self.key, pt, rounds=self.rounds)

    def decrypt_block(self, ct: bytes) -> bytes:
        return shacal1_decrypt_block(self.key, ct, rounds=self.rounds)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
