"""MANTIS low-latency reflection tweakable block cipher (Beierle et al., CRYPTO 2016).

64-bit block, 128-bit key (k0 || k1), 64-bit tweak T, supporting MANTIS5 (10r),
MANTIS6 (12r), and MANTIS7 (14r) per IACR ePrint 2016/660.
"""
from __future__ import annotations

from typing import List, Optional

from .base import BlockCipher

# Involutive 4-bit Midori Sb0 S-box
SBOX = (0xC, 0xA, 0xD, 0x3, 0xE, 0xB, 0xF, 0x7, 0x8, 0x9, 0x1, 0x5, 0x0, 0x2, 0x4, 0x6)

# ShiftCells P and inverse P^{-1} (row-major 4x4 nibbles)
_P = (0, 11, 6, 13, 10, 1, 12, 7, 5, 14, 3, 8, 15, 4, 9, 2)
_PINV = (0, 5, 15, 10, 13, 8, 2, 7, 11, 14, 4, 1, 6, 3, 9, 12)

# Tweak cell permutation h and h^{-1}
_H = (6, 5, 14, 15, 0, 1, 2, 3, 7, 12, 13, 4, 8, 9, 10, 11)
_HINV = tuple(_H.index(i) for i in range(16))

# Round constants c_1..c_8 (pi hex digits) and alpha (sqrt(2) fractional hex)
_RC = (
    0x13198A2E03707344,
    0xA4093822299F31D0,
    0x082EFA98EC4E6C89,
    0x452821E638D01377,
    0xBE5466CF34E90C6C,
    0xC0AC29B7C97C50DD,
    0x3F84D5B5B5470917,
    0x9216D5D98979FB1B,
)
_ALPHA = 0x243F6A8885A308D3


def _int_to_cells(x: int) -> List[int]:
    return [(x >> (60 - 4 * i)) & 0xF for i in range(16)]


def _cells_to_int(cells: List[int]) -> int:
    out = 0
    for c in cells:
        out = (out << 4) | (c & 0xF)
    return out


def _sub_cells(s: List[int]) -> List[int]:
    return [SBOX[c] for c in s]


def _mix_cols(s: List[int]) -> List[int]:
    # Involutive binary matrix M (each row XORs the other 3 elements in the column)
    out = [0] * 16
    for col in range(4):
        c0, c1, c2, c3 = s[col], s[4 + col], s[8 + col], s[12 + col]
        t = c0 ^ c1 ^ c2 ^ c3
        out[col] = t ^ c0
        out[4 + col] = t ^ c1
        out[8 + col] = t ^ c2
        out[12 + col] = t ^ c3
    return out


def _permute(s: List[int], perm: tuple[int, ...]) -> List[int]:
    return [s[perm[i]] for i in range(16)]


def _xor_cells(a: List[int], b: List[int]) -> List[int]:
    return [x ^ y for x, y in zip(a, b)]


def _k0_prime(k0: int) -> int:
    return ((k0 >> 1) | ((k0 & 1) << 63)) ^ (k0 >> 63)


class MantisCipher(BlockCipher):
    """MANTIS5 / MANTIS6 / MANTIS7 tweakable block cipher (64-bit block, 128-bit key, 64-bit tweak)."""

    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, tweak: bytes = bytes(8), variant: Optional[str] = None):
        if len(key) != 16:
            raise ValueError("MANTIS requires a 16-byte (128-bit) key")
        if len(tweak) != 8:
            tweak = (tweak + bytes(8))[:8]
        v = (variant or "MANTIS5").upper()
        if "7" in v:
            self.half_rounds = 7
        elif "6" in v:
            self.half_rounds = 6
        elif "8" in v:
            self.half_rounds = 8
        else:
            self.half_rounds = 5
        self.variant = f"MANTIS{self.half_rounds}"
        self.key = key
        self.tweak = tweak
        self._k0 = int.from_bytes(key[:8], "big")
        self._k1 = int.from_bytes(key[8:], "big")
        self._k0p = _k0_prime(self._k0)

    def _run(self, block: bytes, k0: int, k0p: int, k1: int) -> bytes:
        s = _int_to_cells(int.from_bytes(block, "big"))
        t = _int_to_cells(int.from_bytes(self.tweak, "big"))
        k0c = _int_to_cells(k0)
        k0pc = _int_to_cells(k0p)
        k1c = _int_to_cells(k1)
        alpha_c = _int_to_cells(_ALPHA)

        # Initial whitening: k0 ^ k1 ^ T
        s = _xor_cells(s, _xor_cells(k0c, _xor_cells(k1c, t)))

        # Forward rounds i = 1..r
        for i in range(self.half_rounds):
            s = _sub_cells(s)
            s = _xor_cells(s, _int_to_cells(_RC[i]))
            t = _permute(t, _H)
            s = _xor_cells(s, _xor_cells(k1c, t))
            s = _permute(s, _P)
            s = _mix_cols(s)

        # Middle reflection: S -> M -> S
        s = _sub_cells(s)
        s = _mix_cols(s)
        s = _sub_cells(s)

        # Backward rounds i = r..1
        k1_alpha = _xor_cells(k1c, alpha_c)
        for i in range(self.half_rounds - 1, -1, -1):
            s = _mix_cols(s)
            s = _permute(s, _PINV)
            s = _xor_cells(s, _xor_cells(k1_alpha, t))
            t = _permute(t, _HINV)
            s = _xor_cells(s, _int_to_cells(_RC[i]))
            s = _sub_cells(s)

        # Final whitening: k0' ^ k1 ^ alpha ^ T
        s = _xor_cells(s, _xor_cells(k0pc, _xor_cells(k1_alpha, t)))
        return _cells_to_int(s).to_bytes(8, "big")

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("MANTIS block must be 8 bytes")
        return self._run(block, self._k0, self._k0p, self._k1)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("MANTIS block must be 8 bytes")
        # Alpha-reflection property: D_{k0, k1, T}(C) = E_{k0', k1 ^ alpha, T}(C)
        return self._run(block, self._k0p, self._k0, self._k1 ^ _ALPHA)
