"""Twofish AES Finalist 128-bit block cipher (Schneier et al., 1998).

128-bit block, 128/192/256-bit key, 16 Feistel rounds with key-dependent
S-boxes (q0/q1 permutations + RS Reed-Solomon key derivation), MDS matrix,
and Pseudo-Hadamard Transform (PHT).
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .base import BlockCipher

MASK32 = 0xFFFFFFFF

Q_T = (
    # q0
    (
        (0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4),
        (0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD),
        (0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1),
        (0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA),
    ),
    # q1
    (
        (0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5),
        (0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8),
        (0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF),
        (0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA),
    ),
)

MDS_MATRIX = (
    (0x01, 0xEF, 0x5B, 0x5B),
    (0x5B, 0xEF, 0xEF, 0x01),
    (0xEF, 0x5B, 0x01, 0xEF),
    (0xEF, 0x01, 0xEF, 0x5B),
)

RS_MATRIX = (
    (0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
    (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
    (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
    (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03),
)


def _ror4(x: int) -> int:
    return ((x >> 1) | ((x & 1) << 3)) & 0xF


def _build_q(which: int) -> tuple[int, ...]:
    t0, t1, t2, t3 = Q_T[which]
    out = []
    for x in range(256):
        a0, b0 = (x >> 4) & 0xF, x & 0xF
        a1 = a0 ^ b0
        b1 = a0 ^ _ror4(b0) ^ ((8 * a0) & 0xF)
        a2, b2 = t0[a1], t1[b1]
        a3 = a2 ^ b2
        b3 = a2 ^ _ror4(b2) ^ ((8 * a2) & 0xF)
        a4, b4 = t2[a3], t3[b3]
        out.append((b4 << 4) | a4)
    return tuple(out)


Q0 = _build_q(0)
Q1 = _build_q(1)


def _gf_mul(a: int, b: int, poly: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= poly & 0xFF
        b >>= 1
    return res


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _h_func(x: int, key_list: List[int]) -> int:
    b = [(x >> (8 * i)) & 0xFF for i in range(4)]
    k = len(key_list)
    lbytes = [[(w >> (8 * i)) & 0xFF for i in range(4)] for w in key_list]
    if k == 4:
        b = [Q1[b[0]] ^ lbytes[3][0], Q0[b[1]] ^ lbytes[3][1], Q0[b[2]] ^ lbytes[3][2], Q1[b[3]] ^ lbytes[3][3]]
    if k >= 3:
        b = [Q1[b[0]] ^ lbytes[2][0], Q1[b[1]] ^ lbytes[2][1], Q0[b[2]] ^ lbytes[2][2], Q0[b[3]] ^ lbytes[2][3]]
    b = [
        Q1[Q0[Q0[b[0]] ^ lbytes[1][0]] ^ lbytes[0][0]],
        Q0[Q0[Q1[b[1]] ^ lbytes[1][1]] ^ lbytes[0][1]],
        Q1[Q1[Q0[b[2]] ^ lbytes[1][2]] ^ lbytes[0][2]],
        Q0[Q1[Q1[b[3]] ^ lbytes[1][3]] ^ lbytes[0][3]],
    ]
    z = 0
    for row in range(4):
        acc = 0
        for col in range(4):
            acc ^= _gf_mul(MDS_MATRIX[row][col], b[col], 0x169)
        z |= acc << (8 * row)
    return z


class TwofishCipher(BlockCipher):
    """Twofish 128-bit block cipher (AES Finalist, 128/192/256-bit keys)."""

    block_bytes = 16
    rounds = 16

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) not in (16, 24, 32):
            raise ValueError("Twofish key must be 16, 24, or 32 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.variant = variant or f"Twofish-{len(key) * 8}"
        k = len(key) // 8
        m_words = list(struct.unpack(f"<{2 * k}I", key))
        m_e = [m_words[2 * i] for i in range(k)]
        m_o = [m_words[2 * i + 1] for i in range(k)]
        # RS key-dependent S-box keys (reversed order S_{k-1}..S_0)
        s_vec: List[int] = []
        for i in range(k):
            chunk = key[8 * i : 8 * (i + 1)]
            w = 0
            for row in range(4):
                acc = 0
                for col in range(8):
                    acc ^= _gf_mul(RS_MATRIX[row][col], chunk[col], 0x14D)
                w |= acc << (8 * row)
            s_vec.append(w)
        self.s_keys = list(reversed(s_vec))
        # Expand 40 32-bit subkeys
        rho = 0x01010101
        self.subkeys: List[int] = []
        for i in range(20):
            a = _h_func((2 * i * rho) & MASK32, m_e)
            b = _rotl32(_h_func(((2 * i + 1) * rho) & MASK32, m_o), 8)
            self.subkeys.append((a + b) & MASK32)
            self.subkeys.append(_rotl32((a + 2 * b) & MASK32, 9))

    def _g(self, x: int) -> int:
        return _h_func(x, self.s_keys)

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 16:
            raise ValueError("Twofish block must be 16 bytes")
        r = self.rounds if rounds is None else rounds
        r0, r1, r2, r3 = struct.unpack("<4I", block)
        K = self.subkeys
        r0 ^= K[0]; r1 ^= K[1]; r2 ^= K[2]; r3 ^= K[3]
        for i in range(r):
            t0 = self._g(r0)
            t1 = self._g(_rotl32(r1, 8))
            f0 = (t0 + t1 + K[2 * i + 8]) & MASK32
            f1 = (t0 + 2 * t1 + K[2 * i + 9]) & MASK32
            r2 = _rotr32(r2 ^ f0, 1)
            r3 = _rotl32(r3, 1) ^ f1
            r0, r1, r2, r3 = r2, r3, r0, r1
        # Undo last swap + output whitening
        c0, c1, c2, c3 = r2 ^ K[4], r3 ^ K[5], r0 ^ K[6], r1 ^ K[7]
        return struct.pack("<4I", c0, c1, c2, c3)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 16:
            raise ValueError("Twofish block must be 16 bytes")
        r = self.rounds if rounds is None else rounds
        c0, c1, c2, c3 = struct.unpack("<4I", block)
        K = self.subkeys
        r2, r3, r0, r1 = c0 ^ K[4], c1 ^ K[5], c2 ^ K[6], c3 ^ K[7]
        for i in range(r - 1, -1, -1):
            r0, r1, r2, r3 = r2, r3, r0, r1
            t0 = self._g(r0)
            t1 = self._g(_rotl32(r1, 8))
            f0 = (t0 + t1 + K[2 * i + 8]) & MASK32
            f1 = (t0 + 2 * t1 + K[2 * i + 9]) & MASK32
            r2 = _rotl32(r2, 1) ^ f0
            r3 = _rotr32(r3 ^ f1, 1)
        r0 ^= K[0]; r1 ^= K[1]; r2 ^= K[2]; r3 ^= K[3]
        return struct.pack("<4I", r0, r1, r2, r3)
