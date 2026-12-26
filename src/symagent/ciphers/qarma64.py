"""Reference implementation of the QARMA-64 reflection tweakable block cipher.

Follows Roberto Avanzi (*The QARMA Block Cipher Family*, IACR ToSC 2017(1)),
widely deployed in ARMv8.3 Pointer Authentication (PAC). Supports default
S-box ``sigma_0``, matrix ``M = Q = M_{4,2}``, and round counts ``r = 5, 6, 7``.
"""

from __future__ import annotations

from typing import List, Optional

from .base import BlockCipher

# Official Avanzi ToSC 2017 constants for QARMA-64 (sigma_0)
SIGMA_0 = (0, 14, 2, 10, 9, 15, 8, 11, 6, 4, 3, 7, 13, 12, 1, 5)
TAU = (0, 11, 6, 13, 10, 1, 12, 7, 5, 14, 3, 8, 15, 4, 9, 2)
INV_TAU = tuple(TAU.index(i) for i in range(16))
H_PERM = (6, 5, 14, 15, 0, 1, 2, 3, 7, 12, 13, 4, 8, 9, 10, 11)
INV_H_PERM = tuple(H_PERM.index(i) for i in range(16))
LFSR_INDICES = (0, 1, 3, 4, 8, 11, 13)

ALPHA = 0xC0AC29B7C97C50DD
ROUND_CONSTANTS = (
    0x0000000000000000,
    0x13198A2E03707344,
    0xA4093822299F31D0,
    0x082EFA98EC4E6C89,
    0x452821E638D01377,
    0xBE5466CF34E90C6C,
    0x3F84D5B5B5470917,
    0x9216D5D98979FB1B,
)


def _to_cells(val: int) -> List[int]:
    return [(val >> (60 - 4 * i)) & 0xF for i in range(16)]


def _from_cells(cells: List[int]) -> int:
    out = 0
    for c in cells:
        out = (out << 4) | (c & 0xF)
    return out


def _rol4(x: int, k: int) -> int:
    return ((x << k) | (x >> (4 - k))) & 0xF


def _mix_columns_m42(cells: List[int]) -> List[int]:
    out = [0] * 16
    for col in range(4):
        c0, c1, c2, c3 = cells[col], cells[col + 4], cells[col + 8], cells[col + 12]
        out[col] = _rol4(c1, 1) ^ _rol4(c2, 2) ^ _rol4(c3, 1)
        out[col + 4] = _rol4(c0, 1) ^ _rol4(c2, 1) ^ _rol4(c3, 2)
        out[col + 8] = _rol4(c0, 2) ^ _rol4(c1, 1) ^ _rol4(c3, 1)
        out[col + 12] = _rol4(c0, 1) ^ _rol4(c1, 2) ^ _rol4(c2, 1)
    return out


def _lfsr_cell(x: int) -> int:
    b0 = x & 1
    b1 = (x >> 1) & 1
    b2 = (x >> 2) & 1
    b3 = (x >> 3) & 1
    return ((b0 ^ b1) << 3) | (b3 << 2) | (b2 << 1) | b1


def _inv_lfsr_cell(x: int) -> int:
    b0 = x & 1
    b1 = (x >> 1) & 1
    b2 = (x >> 2) & 1
    b3 = (x >> 3) & 1
    return (b2 << 3) | (b1 << 2) | (b0 << 1) | (b3 ^ b0)


def _tweak_forward(cells: List[int]) -> List[int]:
    permuted = [cells[H_PERM[i]] for i in range(16)]
    for idx in LFSR_INDICES:
        permuted[idx] = _lfsr_cell(permuted[idx])
    return permuted


def _tweak_backward(cells: List[int]) -> List[int]:
    out = list(cells)
    for idx in LFSR_INDICES:
        out[idx] = _inv_lfsr_cell(out[idx])
    return [out[INV_H_PERM[i]] for i in range(16)]


def _omega(w0: int) -> int:
    return (((w0 >> 1) | ((w0 & 1) << 63)) ^ (w0 >> 63)) & 0xFFFFFFFFFFFFFFFF


def _qarma64_core(state_int: int, tweak_int: int, w0: int, k0: int,
                  rounds: int = 5, decrypt: bool = False) -> int:
    w1 = _omega(w0)
    k1 = k0
    if decrypt:
        w0, w1 = w1, w0
        k1 = _from_cells(_mix_columns_m42(_to_cells(k0)))
        k0 ^= ALPHA

    s = _to_cells(state_int ^ w0)
    t = _to_cells(tweak_int)
    k0_c = _to_cells(k0)
    k1_c = _to_cells(k1)
    w1_c = _to_cells(w1)

    # Forward rounds 0 .. rounds-1
    for i in range(rounds):
        rc_c = _to_cells(ROUND_CONSTANTS[i])
        s = [s[j] ^ k0_c[j] ^ t[j] ^ rc_c[j] for j in range(16)]
        if i != 0:
            s = [s[TAU[j]] for j in range(16)]
            s = _mix_columns_m42(s)
        s = [SIGMA_0[c] for c in s]
        t = _tweak_forward(t)

    # Pseudo-reflector (central construction)
    s = [s[j] ^ w1_c[j] ^ t[j] for j in range(16)]
    s = [s[TAU[j]] for j in range(16)]
    s = _mix_columns_m42(s)
    s = [SIGMA_0[c] for c in s]
    s = [s[TAU[j]] for j in range(16)]
    s = _mix_columns_m42(s)
    s = [s[j] ^ k1_c[j] for j in range(16)]
    s = [s[INV_TAU[j]] for j in range(16)]
    s = [SIGMA_0[c] for c in s]
    s = _mix_columns_m42(s)
    s = [s[INV_TAU[j]] for j in range(16)]
    s = [s[j] ^ w0_c for j, w0_c in enumerate(_to_cells(w0))]
    s = [s[j] ^ t[j] for j in range(16)]

    # Backward rounds rounds-1 .. 0
    for i in range(rounds - 1, -1, -1):
        t = _tweak_backward(t)
        s = [SIGMA_0[c] for c in s]
        if i != 0:
            s = _mix_columns_m42(s)
            s = [s[INV_TAU[j]] for j in range(16)]
        rc_c = _to_cells(ROUND_CONSTANTS[i] ^ ALPHA)
        s = [s[j] ^ k0_c[j] ^ t[j] ^ rc_c[j] for j in range(16)]

    return _from_cells(s) ^ w1


class Qarma64Cipher(BlockCipher):
    """QARMA-64-r (default r=5, supports r=5,6,7) reflection tweakable block cipher."""

    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, tweak: bytes = b"\x00" * 8,
                 variant: Optional[str] = None, rounds: Optional[int] = None):
        if len(key) != 16:
            raise ValueError("QARMA-64 requires a 16-byte (128-bit) key w0||k0")
        if len(tweak) != 8:
            raise ValueError("QARMA-64 requires an 8-byte (64-bit) tweak")
        self.w0 = int.from_bytes(key[:8], "big")
        self.k0 = int.from_bytes(key[8:16], "big")
        self.tweak = int.from_bytes(tweak, "big")
        self.variant = variant or "QARMA-64-5"
        if rounds is not None:
            self.rounds = int(rounds)
        elif self.variant.endswith("-6"):
            self.rounds = 6
        elif self.variant.endswith("-7"):
            self.rounds = 7
        else:
            self.rounds = 5

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("QARMA-64 block must be 8 bytes")
        pt = int.from_bytes(block, "big")
        ct = _qarma64_core(pt, self.tweak, self.w0, self.k0, rounds=self.rounds, decrypt=False)
        return ct.to_bytes(8, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("QARMA-64 block must be 8 bytes")
        ct = int.from_bytes(block, "big")
        pt = _qarma64_core(ct, self.tweak, self.w0, self.k0, rounds=self.rounds, decrypt=True)
        return pt.to_bytes(8, "big")
