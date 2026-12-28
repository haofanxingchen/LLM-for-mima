"""Reference implementation of Haraka v2 (Haraka-256 v2 and Haraka-512 v2).

Reference: Stefan Kölbl, Martin M. Lauridsen, Florian Mendel, Christian Rechberger,
"Haraka v2 - Efficient Short-Input Hashing for Post-Quantum Applications",
IACR Transactions on Symmetric Cryptology (ToSC 2016, Issue 2).
"""
from __future__ import annotations

import struct
from typing import Optional

from .snow_v import aes_enc_round, _xor128


def _rc_from_u32(w3: int, w2: int, w1: int, w0: int) -> bytes:
    """Convert _mm_set_epi32(w3, w2, w1, w0) to 16-byte little-endian AES state."""
    return struct.pack("<4I", w0, w1, w2, w3)


# Official 40 128-bit Haraka v2 round constants (ToSC 2016 / kste/haraka reference)
HARAKA_RC: tuple[bytes, ...] = (
    _rc_from_u32(0x0684704C, 0xE620C00A, 0xB2C5FEF0, 0x75817B9D),
    _rc_from_u32(0x8B66B4E1, 0x88F3A06B, 0x640F6BA4, 0x2F08F717),
    _rc_from_u32(0x3402DE2D, 0x53F28498, 0xCF029D60, 0x9F029114),
    _rc_from_u32(0x0ED6EAE6, 0x2E7B4F08, 0xBBF3BCAF, 0xFD5B4F79),
    _rc_from_u32(0xCBCFB0CB, 0x4872448B, 0x79EECD1C, 0xBE397044),
    _rc_from_u32(0x7EEACDEE, 0x6E9032B7, 0x8D5335ED, 0x2B8A057B),
    _rc_from_u32(0x67C28F43, 0x5E2E7CD0, 0xE2412761, 0xDA4FEF1B),
    _rc_from_u32(0x2924D9B0, 0xAFCACC07, 0x675FFDE2, 0x1FC70B3B),
    _rc_from_u32(0xAB4D63F1, 0xE6867FE9, 0xECDB8FCA, 0xB9D465EE),
    _rc_from_u32(0x1C30BF84, 0xD4B7CD64, 0x5B2A404F, 0xAD037E33),
    _rc_from_u32(0xB2CC0BB9, 0x941723BF, 0x69028B2E, 0x8DF69800),
    _rc_from_u32(0xFA0478A6, 0xDE6F5572, 0x4AAA9EC8, 0x5C9D2D8A),
    _rc_from_u32(0xDFB49F2B, 0x6B772A12, 0x0EFA4F2E, 0x29129FD4),
    _rc_from_u32(0x1EA10344, 0xF449A236, 0x32D611AE, 0xBB6A12EE),
    _rc_from_u32(0xAF044988, 0x4B050084, 0x5F9600C9, 0x9CA8ECA6),
    _rc_from_u32(0x21025ED8, 0x9D199C4F, 0x78A2C7E3, 0x27E593EC),
    _rc_from_u32(0xBF3AAAF8, 0xA759C9B7, 0xB9282ECD, 0x82D40173),
    _rc_from_u32(0x6260700D, 0x6186B017, 0x37F2EFD9, 0x10307D6B),
    _rc_from_u32(0x5ACA45C2, 0x21300443, 0x81C29153, 0xF6FC9AC6),
    _rc_from_u32(0x9223973C, 0x226B68BB, 0x2CAF92E8, 0x36D1943A),
    _rc_from_u32(0xD3BF9238, 0x225886EB, 0x6CBAB958, 0xE51071B4),
    _rc_from_u32(0xDB863CE5, 0xAEF0C677, 0x933DFDDD, 0x24E1128D),
    _rc_from_u32(0xBB606268, 0xFFEBA09C, 0x83E48DE3, 0xCB2212B1),
    _rc_from_u32(0x734BD3DC, 0xE2E4D19C, 0x2DB91A4E, 0xC72BF77D),
    _rc_from_u32(0x43BB47C3, 0x61301B43, 0x4B1415C4, 0x2CB3924E),
    _rc_from_u32(0xDBA775A8, 0xE707EFF6, 0x03B231DD, 0x16EB6899),
    _rc_from_u32(0x6DF3614B, 0x3C755977, 0x8E5E2302, 0x7ECA472C),
    _rc_from_u32(0xCDA75A17, 0xD6DE7D77, 0x6D1BE5B9, 0xB88617F9),
    _rc_from_u32(0xEC6B43F0, 0x6BA8E9AA, 0x9D6C069D, 0xA946EE5D),
    _rc_from_u32(0xCB1E6950, 0xF957332B, 0xA2531159, 0x3BF327C1),
    _rc_from_u32(0x2CEE0C75, 0x00DA619C, 0xE4ED0353, 0x600ED0D9),
    _rc_from_u32(0xF0B1A5A1, 0x96E90CAB, 0x80BBBABC, 0x63A4A350),
    _rc_from_u32(0xAE3DB102, 0x5E962988, 0xAB0DDE30, 0x938DCA39),
    _rc_from_u32(0x17BB8F38, 0xD554A40B, 0x8814F3A8, 0x2E75B442),
    _rc_from_u32(0x34BB8A5B, 0x5F427FD7, 0xAEB6B779, 0x360A16F6),
    _rc_from_u32(0x26F65241, 0xCBE55438, 0x43CE5918, 0xFFBAAFDE),
    _rc_from_u32(0x4CE99A54, 0xB9F3026A, 0xA2CA9CF7, 0x839EC978),
    _rc_from_u32(0xAE51A51A, 0x1BDFF7BE, 0x40C06E28, 0x22901235),
    _rc_from_u32(0xA0C1613C, 0xBA7ED22B, 0xC173BC0F, 0x48A659CF),
    _rc_from_u32(0x756ACC03, 0x02288288, 0x4AD6BDFD, 0xE9C59DA1),
)


def _unpacklo_epi32(a: bytes, b: bytes) -> bytes:
    return a[0:4] + b[0:4] + a[4:8] + b[4:8]


def _unpackhi_epi32(a: bytes, b: bytes) -> bytes:
    return a[8:12] + b[8:12] + a[12:16] + b[12:16]


def _mix256(s0: bytes, s1: bytes) -> tuple[bytes, bytes]:
    return _unpacklo_epi32(s0, s1), _unpackhi_epi32(s0, s1)


_MIX512_COL_PERM = (3, 11, 7, 15, 8, 0, 12, 4, 9, 1, 13, 5, 2, 10, 6, 14)


def _mix512(s0: bytes, s1: bytes, s2: bytes, s3: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    states = (s0, s1, s2, s3)
    cols = [states[k >> 2][(k & 3) * 4:(k & 3) * 4 + 4] for k in range(16)]
    pcols = [cols[idx] for idx in _MIX512_COL_PERM]
    return (
        b"".join(pcols[0:4]),
        b"".join(pcols[4:8]),
        b"".join(pcols[8:12]),
        b"".join(pcols[12:16]),
    )


def haraka256(data: bytes) -> bytes:
    """Haraka-256 v2: 32-byte input -> 32-byte digest."""
    if len(data) != 32:
        data = data.ljust(32, b"\x00")[:32]
    s0, s1 = data[:16], data[16:32]
    for r in range(5):
        s0 = aes_enc_round(s0, HARAKA_RC[4 * r + 0])
        s1 = aes_enc_round(s1, HARAKA_RC[4 * r + 1])
        s0 = aes_enc_round(s0, HARAKA_RC[4 * r + 2])
        s1 = aes_enc_round(s1, HARAKA_RC[4 * r + 3])
        s0, s1 = _mix256(s0, s1)
    return _xor128(s0, data[:16]) + _xor128(s1, data[16:32])


def haraka512(data: bytes) -> bytes:
    """Haraka-512 v2: 64-byte input -> 32-byte truncated digest."""
    if len(data) != 64:
        data = data.ljust(64, b"\x00")[:64]
    s0, s1, s2, s3 = data[0:16], data[16:32], data[32:48], data[48:64]
    for r in range(5):
        s0 = aes_enc_round(s0, HARAKA_RC[8 * r + 0])
        s1 = aes_enc_round(s1, HARAKA_RC[8 * r + 1])
        s2 = aes_enc_round(s2, HARAKA_RC[8 * r + 2])
        s3 = aes_enc_round(s3, HARAKA_RC[8 * r + 3])
        s0 = aes_enc_round(s0, HARAKA_RC[8 * r + 4])
        s1 = aes_enc_round(s1, HARAKA_RC[8 * r + 5])
        s2 = aes_enc_round(s2, HARAKA_RC[8 * r + 6])
        s3 = aes_enc_round(s3, HARAKA_RC[8 * r + 7])
        s0, s1, s2, s3 = _mix512(s0, s1, s2, s3)
    s0 = _xor128(s0, data[0:16])
    s1 = _xor128(s1, data[16:32])
    s2 = _xor128(s2, data[32:48])
    s3 = _xor128(s3, data[48:64])
    # Official Haraka-512 v2 truncation: bytes [8:16] of s0, s1 and [0:8] of s2, s3
    return s0[8:16] + s1[8:16] + s2[0:8] + s3[0:8]


class HarakaHash:
    """Haraka v2 short-input hash family (Haraka-256 v2 and Haraka-512 v2)."""

    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 32

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if key:
            raise ValueError("Haraka does not take a key")
        self.variant = variant or "Haraka-256v2"
        self.is_512 = "512" in self.variant
        self.block_bytes = 64 if self.is_512 else 32

    def digest(self, data: bytes) -> bytes:
        return haraka512(data) if self.is_512 else haraka256(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hash_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.hash_hex(plaintext_hex)
