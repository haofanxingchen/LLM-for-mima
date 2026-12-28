"""Reference implementation of Pyjamask-128 (Goudarzi et al., NIST LWC R2).

Side-channel masking-friendly 128-bit block cipher with 128-bit key and 14 rounds:
  - 4-bit bitsliced S-box across four 32-bit rows (minimal 4 AND gates per 4 bits)
  - Four distinct 32x32 circulant binary diffusion matrices M0, M1, M2, M3 (exact
    published NIST LWC Round 2 specification)
  - Key schedule using MixColumns + circulant matrix MK + round constants.
"""

from __future__ import annotations

import struct
from typing import List, Optional

# Official Pyjamask-128 circulant matrix first rows (Goudarzi et al. NIST LWC R2)
COL_M0 = 0xA3861085
COL_M1 = 0x63417021
COL_M2 = 0x692CF280
COL_M3 = 0x48A54813
COL_MK = 0xB881B9CA

_KEY_RCONS = [0x00000080, 0x00006A00, 0x003F0000, 0x24000000]


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _mat_mul_circ32(first_row: int, v: int) -> int:
    """Multiply 32-bit column vector v by circulant binary matrix defined by first_row."""
    acc = 0
    row = first_row
    for i in range(32):
        # Dot product of row with v
        parity = (row & v).bit_count() & 1
        acc = (acc << 1) | parity
        row = _rotr32(row, 1)
    return acc & 0xFFFFFFFF


def _invert_circ32_matrix(first_row: int) -> int:
    """Compute first row of inverse circulant binary 32x32 matrix over GF(2) by Gaussian elimination."""
    # Solve M * col0_inv = e_0 (where e_0 = 0x80000000) -> circulant inverse has same first column reversed
    rows = [_rotr32(first_row, i) for i in range(32)]
    rhs = [1 if i == 0 else 0 for i in range(32)]
    for col in range(32):
        bit = 1 << (31 - col)
        piv = next(r for r in range(col, 32) if rows[r] & bit)
        rows[col], rows[piv] = rows[piv], rows[col]
        rhs[col], rhs[piv] = rhs[piv], rhs[col]
        for r in range(32):
            if r != col and (rows[r] & bit):
                rows[r] ^= rows[col]
                rhs[r] ^= rhs[col]
    # rhs is first column of M^{-1}; for circulant matrix, M^{-1}[0][j] = M^{-1}[(32-j)%32][0]
    inv_row = 0
    for j in range(32):
        inv_row = (inv_row << 1) | rhs[(32 - j) % 32]
    return inv_row


_INV_M0 = _invert_circ32_matrix(COL_M0)
_INV_M1 = _invert_circ32_matrix(COL_M1)
_INV_M2 = _invert_circ32_matrix(COL_M2)
_INV_M3 = _invert_circ32_matrix(COL_M3)


def _sub_bytes_128(s0: int, s1: int, s2: int, s3: int):
    """Official Pyjamask-128 bitsliced 4-bit S-box (4 AND gates)."""
    s0 ^= s3
    s3 ^= s0 & s1
    s0 ^= s1 & s2
    s1 ^= s2 & s3
    s2 ^= s0 & s3
    s2 ^= s1
    s1 ^= s0
    s3 = (~s3) & 0xFFFFFFFF
    s2, s3 = s3, s2
    return s0 & 0xFFFFFFFF, s1 & 0xFFFFFFFF, s2 & 0xFFFFFFFF, s3 & 0xFFFFFFFF


def _inv_sub_bytes_128(s0: int, s1: int, s2: int, s3: int):
    s2, s3 = s3, s2
    s3 = (~s3) & 0xFFFFFFFF
    s1 ^= s0
    s2 ^= s1
    s2 ^= s0 & s3
    s1 ^= s2 & s3
    s0 ^= s1 & s2
    s3 ^= s0 & s1
    s0 ^= s3
    return s0 & 0xFFFFFFFF, s1 & 0xFFFFFFFF, s2 & 0xFFFFFFFF, s3 & 0xFFFFFFFF


def _expand_pyjamask_keys(key: bytes, rounds: int = 14) -> List[List[int]]:
    k = list(struct.unpack(">4I", key))
    rks: List[List[int]] = [list(k)]
    for r in range(rounds):
        # MixColumns on 4-word key state (XOR sum of other 3 words)
        t = k[0] ^ k[1] ^ k[2] ^ k[3]
        k = [w ^ t for w in k]
        # MixAndRotateRows
        k[0] = _mat_mul_circ32(COL_MK, k[0])
        k[1] = _rotr32(k[1], 8)
        k[2] = _rotr32(k[2], 15)
        k[3] = _rotr32(k[3], 18)
        # AddRoundConstants
        k[0] ^= _KEY_RCONS[0] ^ r
        k[1] ^= _KEY_RCONS[1]
        k[2] ^= _KEY_RCONS[2]
        k[3] ^= _KEY_RCONS[3]
        rks.append(list(k))
    return rks


class PyjamaskCipher:
    """NIST LWC R2 Pyjamask-128 block cipher (128-bit block, 128-bit key, 14 rounds)."""

    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes, variant: Optional[str] = None, rounds: int = 14):
        if len(key) != 16:
            raise ValueError("Pyjamask-128 requires a 16-byte key")
        self.key = key
        self.variant = variant or "Pyjamask-128"
        self.rounds = rounds
        self.rks = _expand_pyjamask_keys(key, rounds)

    def encrypt_block(self, block: bytes) -> bytes:
        s0, s1, s2, s3 = struct.unpack(">4I", block)
        for r in range(self.rounds):
            rk = self.rks[r]
            s0 ^= rk[0]; s1 ^= rk[1]; s2 ^= rk[2]; s3 ^= rk[3]
            s0, s1, s2, s3 = _sub_bytes_128(s0, s1, s2, s3)
            s0 = _mat_mul_circ32(COL_M0, s0)
            s1 = _mat_mul_circ32(COL_M1, s1)
            s2 = _mat_mul_circ32(COL_M2, s2)
            s3 = _mat_mul_circ32(COL_M3, s3)
        rk = self.rks[self.rounds]
        s0 ^= rk[0]; s1 ^= rk[1]; s2 ^= rk[2]; s3 ^= rk[3]
        return struct.pack(">4I", s0, s1, s2, s3)

    def decrypt_block(self, block: bytes) -> bytes:
        s0, s1, s2, s3 = struct.unpack(">4I", block)
        rk = self.rks[self.rounds]
        s0 ^= rk[0]; s1 ^= rk[1]; s2 ^= rk[2]; s3 ^= rk[3]
        for r in range(self.rounds - 1, -1, -1):
            s0 = _mat_mul_circ32(_INV_M0, s0)
            s1 = _mat_mul_circ32(_INV_M1, s1)
            s2 = _mat_mul_circ32(_INV_M2, s2)
            s3 = _mat_mul_circ32(_INV_M3, s3)
            s0, s1, s2, s3 = _inv_sub_bytes_128(s0, s1, s2, s3)
            rk = self.rks[r]
            s0 ^= rk[0]; s1 ^= rk[1]; s2 ^= rk[2]; s3 ^= rk[3]
        return struct.pack(">4I", s0, s1, s2, s3)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
