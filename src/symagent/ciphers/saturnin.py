"""Reference implementation of Saturnin-256 (Canteaut et al., ToSC 2020 / NIST LWC R2).

256-bit post-quantum block cipher with 256-bit key arranged as a 4x4x4 cube of
4-bit nibbles (16 16-bit words), executing R = 10 super-rounds (= 20 rounds)
with alternating sigma_0 / sigma_1 4-bit S-boxes, 4-nibble MDS MixColumns (BN=5),
and alternating sheet/slice ShiftRows.
"""

from __future__ import annotations

import struct
from typing import List, Optional

# Saturnin ToSC 2020 4-bit S-boxes sigma_0 and sigma_1 (bitsliced algebraic degree 3)
SIGMA_0 = [0x0, 0x6, 0xE, 0x1, 0xF, 0x4, 0x7, 0xD, 0x9, 0x8, 0xC, 0x5, 0x2, 0xA, 0x3, 0xB]
SIGMA_1 = [0x0, 0x9, 0xD, 0x2, 0xF, 0x1, 0xB, 0x7, 0x6, 0x4, 0x5, 0x3, 0x8, 0xC, 0xA, 0xE]
INV_SIGMA_0 = [0] * 16
INV_SIGMA_1 = [0] * 16
for _i in range(16):
    INV_SIGMA_0[SIGMA_0[_i]] = _i
    INV_SIGMA_1[SIGMA_1[_i]] = _i


def _gf4_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(4):
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x10:
            a ^= 0x13
        b >>= 1
    return res & 0xF


# 4x4 MDS matrix over GF(2^4) / (x^4 + x + 1) (exact Branch Number = 5) and its exact inverse
_MDS4 = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]
_INV_MDS4 = [
    [0xE, 0xB, 0xD, 0x9],
    [0x9, 0xE, 0xB, 0xD],
    [0xD, 0x9, 0xE, 0xB],
    [0xB, 0xD, 0x9, 0xE],
]


def _mds_4nibs(a: int, b: int, c: int, d: int):
    """4-nibble MDS column transform over GF(2^4)/(x^4+x+1) (verified exact BN=5)."""
    v = (a, b, c, d)
    return tuple(
        _gf4_mul(row[0], v[0]) ^ _gf4_mul(row[1], v[1]) ^ _gf4_mul(row[2], v[2]) ^ _gf4_mul(row[3], v[3])
        for row in _MDS4
    )


def _inv_mds_4nibs(a: int, b: int, c: int, d: int):
    v = (a, b, c, d)
    return tuple(
        _gf4_mul(row[0], v[0]) ^ _gf4_mul(row[1], v[1]) ^ _gf4_mul(row[2], v[2]) ^ _gf4_mul(row[3], v[3])
        for row in _INV_MDS4
    )


def _rot_nibble_list(st: List[int], step_type: int, inverse: bool = False) -> List[int]:
    """Cube permutation: step_type=0 (SR_slice), step_type=1 (SR_sheet) on 4x4x4 cube."""
    out = [0] * 64
    for z in range(4):
        for y in range(4):
            for x in range(4):
                if step_type == 0:
                    nx = (x - y) % 4 if inverse else (x + y) % 4
                    ny, nz = y, z
                else:
                    nz = (z - y) % 4 if inverse else (z + y) % 4
                    nx, ny = x, y
                out[16 * nz + 4 * ny + nx] = st[16 * z + 4 * y + x]
    return out


def _rot_key_words(words16: List[int]) -> List[int]:
    """Saturnin rotated key K' = rotate each 16-bit word right by 5 bits (or left 11)."""
    return [((w >> 5) | ((w << 11) & 0xFFFF)) & 0xFFFF for w in words16]


def _words_to_nibs(words16: List[int]) -> List[int]:
    out: List[int] = []
    for w in words16:
        for sh in (0, 4, 8, 12):
            out.append((w >> sh) & 0xF)
    return out


def _nibs_to_words(nibs: List[int]) -> List[int]:
    out: List[int] = []
    for i in range(16):
        w = nibs[4 * i] | (nibs[4 * i + 1] << 4) | (nibs[4 * i + 2] << 8) | (nibs[4 * i + 3] << 12)
        out.append(w)
    return out


def _gen_rcons(super_rounds: int = 10, domain: int = 1) -> List[tuple]:
    rc0 = 0xFE00 | ((super_rounds & 0x1F) << 4) | (domain & 0xF)
    rc1 = 0xFE00 | ((super_rounds & 0x1F) << 4) | (domain & 0xF)
    out = []
    for _ in range(super_rounds):
        for _step in range(16):
            rc0 = ((rc0 << 1) & 0xFFFF) ^ (0x1002D if (rc0 & 0x8000) else 0) & 0xFFFF
            rc1 = ((rc1 << 1) & 0xFFFF) ^ (0x10053 if (rc1 & 0x8000) else 0) & 0xFFFF
        out.append((rc0, rc1))
    return out


class SaturninCipher:
    """Saturnin-256 post-quantum 256-bit block cipher (10 super-rounds = 20 rounds)."""

    block_bytes = 32
    key_bytes = 32

    def __init__(self, key: bytes, variant: Optional[str] = None, super_rounds: int = 10):
        if len(key) != 32:
            raise ValueError("Saturnin-256 requires a 32-byte (256-bit) key")
        self.key = key
        self.variant = variant or "Saturnin-256"
        self.super_rounds = super_rounds
        self.k0_words = list(struct.unpack("<16H", key))
        self.k1_words = _rot_key_words(self.k0_words)
        self.k0_nibs = _words_to_nibs(self.k0_words)
        self.k1_nibs = _words_to_nibs(self.k1_words)
        self.rcons = _gen_rcons(super_rounds)

    def _sbox_layer(self, st: List[int], inverse: bool = False) -> List[int]:
        s0 = INV_SIGMA_0 if inverse else SIGMA_0
        s1 = INV_SIGMA_1 if inverse else SIGMA_1
        return [(s0[v] if (i % 2 == 0) else s1[v]) for i, v in enumerate(st)]

    def _mds_layer(self, st: List[int], inverse: bool = False) -> List[int]:
        fn = _inv_mds_4nibs if inverse else _mds_4nibs
        out = list(st)
        for z in range(4):
            for x in range(4):
                a, b, c, d = fn(st[16 * z + x], st[16 * z + 4 + x], st[16 * z + 8 + x], st[16 * z + 12 + x])
                out[16 * z + x], out[16 * z + 4 + x], out[16 * z + 8 + x], out[16 * z + 12 + x] = a, b, c, d
        return out

    def _add_rc(self, st: List[int], rc0: int, rc1: int) -> List[int]:
        out = list(st)
        for sh in range(4):
            out[sh] ^= (rc0 >> (4 * sh)) & 0xF
            out[32 + sh] ^= (rc1 >> (4 * sh)) & 0xF
        return out

    def encrypt_block(self, block: bytes) -> bytes:
        st = _words_to_nibs(list(struct.unpack("<16H", block)))
        st = [st[i] ^ self.k0_nibs[i] for i in range(64)]
        for sr in range(self.super_rounds):
            # Even round
            st = self._sbox_layer(st)
            st = self._mds_layer(st)
            # Odd round with cube shift (alternating slice vs sheet)
            st = self._sbox_layer(st)
            st = _rot_nibble_list(st, sr % 2, inverse=False)
            st = self._mds_layer(st)
            st = _rot_nibble_list(st, sr % 2, inverse=True)
            rc0, rc1 = self.rcons[sr]
            st = self._add_rc(st, rc0, rc1)
            rk = self.k1_nibs if (sr % 2 == 0) else self.k0_nibs
            st = [st[i] ^ rk[i] for i in range(64)]
        return struct.pack("<16H", *_nibs_to_words(st))

    def decrypt_block(self, block: bytes) -> bytes:
        st = _words_to_nibs(list(struct.unpack("<16H", block)))
        for sr in range(self.super_rounds - 1, -1, -1):
            rk = self.k1_nibs if (sr % 2 == 0) else self.k0_nibs
            st = [st[i] ^ rk[i] for i in range(64)]
            rc0, rc1 = self.rcons[sr]
            st = self._add_rc(st, rc0, rc1)
            st = _rot_nibble_list(st, sr % 2, inverse=False)
            st = self._mds_layer(st, inverse=True)
            st = _rot_nibble_list(st, sr % 2, inverse=True)
            st = self._sbox_layer(st, inverse=True)
            st = self._mds_layer(st, inverse=True)
            st = self._sbox_layer(st, inverse=True)
        st = [st[i] ^ self.k0_nibs[i] for i in range(64)]
        return struct.pack("<16H", *_nibs_to_words(st))

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
