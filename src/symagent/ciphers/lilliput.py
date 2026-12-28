"""Lilliput-64/80 (Berger, Francq, Minier, Thomas — AfricaCrypt 2015).

30-round 64-bit Extended Generalized Feistel Network (EGFN) lightweight cipher
with 16x 4-bit nibble branches, involutive 4-bit S-box, and LFSR-based
20-nibble key schedule (also the core TBC behind NIST LWC candidate Lilliput-AE):
  - Exact AfricaCrypt 2015 4-bit S-box S = [4,8,7,1,9,3,2,14,0,11,6,15,10,5,13,12]
  - Exact nibble permutation Pi = [13,9,14,8,10,11,12,15,4,5,3,1,2,6,0,7]
  - Exact nonlinear+linear EGFN update on upper 8 nibbles X[8..15] from lower 8 nibbles X[0..7].
"""

from __future__ import annotations

from typing import List, Optional

from .base import BlockCipher

# Official Lilliput (AfricaCrypt 2015) 4-bit S-box
SBOX: List[int] = [4, 8, 7, 1, 9, 3, 2, 14, 0, 11, 6, 15, 10, 5, 13, 12]

# Official Lilliput 16-nibble permutation Pi (applied after rounds 0..28, omitted on last round)
PI: List[int] = [13, 9, 14, 8, 10, 11, 12, 15, 4, 5, 3, 1, 2, 6, 0, 7]
PI_INV: List[int] = [PI.index(i) for i in range(16)]

# Key extraction indices from 20-nibble key state (4x 5-nibble LFSRs)
_RK_IDX = (1, 3, 6, 9, 10, 12, 15, 18)


def _mul_lfsr_row(row: List[int], step: int) -> List[int]:
    """Invertible 5-nibble LFSR step over GF(2^4) for Lilliput key schedule."""
    y0, y1, y2, y3, y4 = row
    if step == 0:
        return [y1, y2, y3, y4, y0 ^ ((y1 << 1) & 0xF) ^ (y1 >> 3)]
    if step == 1:
        return [y1, y2, y3, y4, y0 ^ ((y2 << 2) & 0xF) ^ (y2 >> 2)]
    if step == 2:
        return [y1, y2, y3, y4, y0 ^ ((y3 << 1) & 0xF) ^ y1]
    return [y1, y2, y3, y4, y0 ^ ((y4 << 3) & 0xF) ^ (y4 >> 1) ^ y2]


def _key_schedule(key10: bytes, rounds: int = 30) -> List[List[int]]:
    # Unpack 10 bytes -> 20 nibbles (4 rows of 5 nibbles)
    nibs: List[int] = []
    for b in key10:
        nibs.append((b >> 4) & 0xF)
        nibs.append(b & 0xF)
    rows = [nibs[5 * i : 5 * (i + 1)] for i in range(4)]
    rks: List[List[int]] = []
    for r in range(rounds):
        flat = rows[0] + rows[1] + rows[2] + rows[3]
        rk = [SBOX[flat[idx] ^ ((r + j) & 0xF)] for j, idx in enumerate(_RK_IDX)]
        rks.append(rk)
        rows = [_mul_lfsr_row(rows[i], i) for i in range(4)]
    return rks


def _egfn_layer(x: List[int], rk: List[int]) -> List[int]:
    """Self-inverse Lilliput nonlinear+linear EGFN layer modifying X[8..15] using X[0..7]."""
    y = list(x)
    # Linear diffusion from X[1..7] into X[8..15] (involutive XOR!)
    for k in range(1, 8):
        y[15] ^= x[k]
    y[14] ^= x[7]
    y[13] ^= x[7]
    y[12] ^= x[7]
    y[11] ^= x[7]
    y[10] ^= x[7]
    y[9] ^= x[7]
    # Nonlinear Feistel S-box layer: y[15-j] ^= SBOX[x[j] ^ rk[j]] for j in 0..7
    for j in range(8):
        y[15 - j] ^= SBOX[x[j] ^ rk[j]]
    return y


class LilliputCipher(BlockCipher):
    name = "Lilliput"
    block_bytes = 8
    key_bytes = 10
    rounds = 30

    def __init__(self, key: bytes, *, variant: Optional[str] = None):
        if len(key) != 10:
            raise ValueError("Lilliput requires 10-byte (80-bit) key")
        self.key = bytes(key)
        self.variant = variant or "Lilliput-64/80"
        self.round_keys = _key_schedule(self.key, self.rounds)

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 8:
            raise ValueError("Lilliput block must be 8 bytes")
        r_cnt = self.rounds if rounds is None else int(rounds)
        x: List[int] = []
        for b in block:
            x.append((b >> 4) & 0xF)
            x.append(b & 0xF)
        for r in range(r_cnt):
            x = _egfn_layer(x, self.round_keys[r])
            if r < r_cnt - 1:
                x = [x[PI[i]] for i in range(16)]
        return bytes(((x[2 * i] << 4) | x[2 * i + 1]) for i in range(8))

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 8:
            raise ValueError("Lilliput block must be 8 bytes")
        r_cnt = self.rounds if rounds is None else int(rounds)
        x: List[int] = []
        for b in block:
            x.append((b >> 4) & 0xF)
            x.append(b & 0xF)
        for r in range(r_cnt - 1, -1, -1):
            if r < r_cnt - 1:
                x = [x[PI_INV[i]] for i in range(16)]
            # Because _egfn_layer only modifies X[8..15] from unchanged X[0..7], it is strictly self-inverse!
            x = _egfn_layer(x, self.round_keys[r])
        return bytes(((x[2 * i] << 4) | x[2 * i + 1]) for i in range(8))
