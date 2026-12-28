"""SHACAL-2 256-bit block / 512-bit key block cipher reference implementation (Handschuh & Naccache, NESSIE Selected).

Converts the 64-round SHA-256 compression function (without Davies-Meyer feed-forward)
into an invertible 256-bit block cipher keyed by a 128..512-bit key (zero-padded to 512 bits).
Forward encryption matches FIPS 180-4 SHA-256 compression state bit-for-bit!
"""
from __future__ import annotations

import struct
from typing import List, Optional

MASK32 = 0xFFFFFFFF

_K256 = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _ror32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _sigma0(x: int) -> int:
    return _ror32(x, 7) ^ _ror32(x, 18) ^ (x >> 3)


def _sigma1(x: int) -> int:
    return _ror32(x, 17) ^ _ror32(x, 19) ^ (x >> 10)


def _cap_sigma0(x: int) -> int:
    return _ror32(x, 2) ^ _ror32(x, 13) ^ _ror32(x, 22)


def _cap_sigma1(x: int) -> int:
    return _ror32(x, 6) ^ _ror32(x, 11) ^ _ror32(x, 25)


def _ch(x: int, y: int, z: int) -> int:
    return (x & y) ^ ((~x & MASK32) & z)


def _maj(x: int, y: int, z: int) -> int:
    return (x & y) ^ (x & z) ^ (y & z)


class Shacal2Cipher:
    """SHACAL-2 256-bit block / 512-bit key / 64-round ARX block cipher (NESSIE Selected)."""

    block_bytes = 32
    key_bytes = 64

    def __init__(self, key: bytes, variant: Optional[str] = None, rounds: int = 64):
        if not (16 <= len(key) <= 64):
            raise ValueError("SHACAL-2 key must be between 16 and 64 bytes (128..512 bits)")
        self.key = key
        self.rounds = rounds
        self.variant = variant or "SHACAL-2"
        padded = key.ljust(64, b"\x00")
        w = list(struct.unpack(">16I", padded))
        for i in range(16, 64):
            w.append((_sigma1(w[i - 2]) + w[i - 7] + _sigma0(w[i - 15]) + w[i - 16]) & MASK32)
        self.w: List[int] = w

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("SHACAL-2 block must be 32 bytes (256 bits)")
        a, b, c, d, e, f, g, h = struct.unpack(">8I", block)
        for i in range(self.rounds):
            t1 = (h + _cap_sigma1(e) + _ch(e, f, g) + _K256[i] + self.w[i]) & MASK32
            t2 = (_cap_sigma0(a) + _maj(a, b, c)) & MASK32
            a, b, c, d, e, f, g, h = (t1 + t2) & MASK32, a, b, c, (d + t1) & MASK32, e, f, g
        return struct.pack(">8I", a, b, c, d, e, f, g, h)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("SHACAL-2 block must be 32 bytes (256 bits)")
        a, b, c, d, e, f, g, h = struct.unpack(">8I", block)
        for i in range(self.rounds - 1, -1, -1):
            # In forward step i: new_a = t1 + t2, new_b = old_a, ..., new_e = old_d + t1, new_f = old_e, new_g = old_f, new_h = old_g
            old_a, old_b, old_c = b, c, d
            old_e, old_f, old_g = f, g, h
            t2 = (_cap_sigma0(old_a) + _maj(old_a, old_b, old_c)) & MASK32
            t1 = (a - t2) & MASK32
            old_d = (e - t1) & MASK32
            old_h = (t1 - _cap_sigma1(old_e) - _ch(old_e, old_f, old_g) - _K256[i] - self.w[i]) & MASK32
            a, b, c, d, e, f, g, h = old_a, old_b, old_c, old_d, old_e, old_f, old_g, old_h
        return struct.pack(">8I", a, b, c, d, e, f, g, h)

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 32]) for i in range(0, len(raw), 32)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 32]) for i in range(0, len(raw), 32)).hex()
