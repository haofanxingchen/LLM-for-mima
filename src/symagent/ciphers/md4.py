"""MD4 128-bit cryptographic hash function (Ronald Rivest, RFC 1320, 1990/1992).

3-round (48-step) Merkle-Damgård ARX compression function; historic landmark
broken in 2^8 operations for collisions (Wang et al., EUROCRYPT 2005) and 2^102
for preimages (Leurent, FSE 2008).
"""
from __future__ import annotations

import struct
from typing import Optional

MASK32 = 0xFFFFFFFF


def _rol32(x: int, n: int) -> int:
    x &= MASK32
    return ((x << n) | (x >> (32 - n))) & MASK32


def md4_digest(data: bytes) -> bytes:
    """Compute RFC 1320 MD4 128-bit digest."""
    bit_len = len(data) * 8
    msg = bytearray(data)
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0x00)
    msg.extend(struct.pack("<Q", bit_len))

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for off in range(0, len(msg), 64):
        x = struct.unpack_from("<16I", msg, off)
        a, b, c, d = a0, b0, c0, d0

        # Round 1: F(b, c, d) = (b & c) | (~b & d)
        s1 = (3, 7, 11, 19)
        for i in range(16):
            f = (b & c) | ((~b & MASK32) & d)
            a, b, c, d = d, _rol32((a + f + x[i]) & MASK32, s1[i % 4]), b, c

        # Round 2: G(b, c, d) = (b & c) | (b & d) | (c & d)
        s2 = (3, 5, 9, 13)
        idx2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        for i in range(16):
            g = (b & c) | (b & d) | (c & d)
            a, b, c, d = d, _rol32((a + g + x[idx2[i]] + 0x5A827999) & MASK32, s2[i % 4]), b, c

        # Round 3: H(b, c, d) = b ^ c ^ d
        s3 = (3, 9, 11, 15)
        idx3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for i in range(16):
            h = b ^ c ^ d
            a, b, c, d = d, _rol32((a + h + x[idx3[i]] + 0x6ED9EBA1) & MASK32, s3[i % 4]), b, c

        a0 = (a0 + a) & MASK32
        b0 = (b0 + b) & MASK32
        c0 = (c0 + c) & MASK32
        d0 = (d0 + d) & MASK32

    return struct.pack("<4I", a0, b0, c0, d0)


class Md4Hash:
    """MD4 hash wrapper compatible with SymAgent KAT verifier."""

    def __init__(
        self,
        key: bytes = b"",
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        self.variant = variant or "MD4"

    def digest(self, data: bytes) -> bytes:
        return md4_digest(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
