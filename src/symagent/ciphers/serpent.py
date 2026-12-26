"""Reference implementation of the Serpent block cipher (AES Competition Runner-Up).

Follows Anderson, Biham, and Knudsen (1998): 128-bit block, 128/192/256-bit key,
32-round bit-sliced SPN with 8 distinct 4-bit S-boxes (S0..S7) and a 128-bit
ARX-style linear transformation. Uses standard little-endian word byte order
matching Libgcrypt / Crypto++ / Botan (all-zero 128-bit key & PT ->
``d29d576fcea3a3a7ed9099f29273d78e``).
"""

from __future__ import annotations

import struct
from typing import List, Tuple

from .base import BlockCipher

MASK32 = 0xFFFFFFFF
PHI = 0x9E3779B9

SBOXES: Tuple[Tuple[int, ...], ...] = (
    (3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12),
    (15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4),
    (8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2),
    (0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14),
    (1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13),
    (15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1),
    (7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0),
    (1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6),
)
INV_SBOXES: Tuple[Tuple[int, ...], ...] = tuple(
    tuple(sb.index(i) for i in range(16)) for sb in SBOXES
)


def _rol32(x: int, n: int) -> int:
    return (((x << n) & MASK32) | (x >> (32 - n))) & MASK32


def _ror32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & MASK32)) & MASK32


def _apply_sbox_bitslice(sbox: Tuple[int, ...], words: List[int]) -> List[int]:
    """Apply 4-bit ``sbox`` across 32 parallel bit-sliced lanes of 4 32-bit words."""
    out = [0, 0, 0, 0]
    w0, w1, w2, w3 = words
    for bit in range(32):
        idx = ((w0 >> bit) & 1) | (((w1 >> bit) & 1) << 1) | (((w2 >> bit) & 1) << 2) | (((w3 >> bit) & 1) << 3)
        y = sbox[idx]
        if y & 1:
            out[0] |= 1 << bit
        if y & 2:
            out[1] |= 1 << bit
        if y & 4:
            out[2] |= 1 << bit
        if y & 8:
            out[3] |= 1 << bit
    return out


def _linear_transform(x: List[int]) -> List[int]:
    x0, x1, x2, x3 = x
    x0 = _rol32(x0, 13)
    x2 = _rol32(x2, 3)
    x1 = (x1 ^ x0 ^ x2) & MASK32
    x3 = (x3 ^ x2 ^ ((x0 << 3) & MASK32)) & MASK32
    x1 = _rol32(x1, 1)
    x3 = _rol32(x3, 7)
    x0 = (x0 ^ x1 ^ x3) & MASK32
    x2 = (x2 ^ x3 ^ ((x1 << 7) & MASK32)) & MASK32
    x0 = _rol32(x0, 5)
    x2 = _rol32(x2, 22)
    return [x0, x1, x2, x3]


def _inv_linear_transform(x: List[int]) -> List[int]:
    x0, x1, x2, x3 = x
    x2 = _ror32(x2, 22)
    x0 = _ror32(x0, 5)
    x2 = (x2 ^ x3 ^ ((x1 << 7) & MASK32)) & MASK32
    x0 = (x0 ^ x1 ^ x3) & MASK32
    x3 = _ror32(x3, 7)
    x1 = _ror32(x1, 1)
    x3 = (x3 ^ x2 ^ ((x0 << 3) & MASK32)) & MASK32
    x1 = (x1 ^ x0 ^ x2) & MASK32
    x2 = _ror32(x2, 3)
    x0 = _ror32(x0, 13)
    return [x0, x1, x2, x3]


def expand_key(key: bytes) -> List[List[int]]:
    """Expand 16/24/32-byte key into 33 4-word bitsliced Serpent round keys."""
    if len(key) not in (16, 24, 32):
        raise ValueError("Serpent key must be 16, 24, or 32 bytes")
    # Standard Serpent byte order: pad with 0x01 byte then 0x00 bytes to 32 bytes
    padded = bytearray(key)
    if len(padded) < 32:
        padded.append(0x01)
        padded.extend(b"\x00" * (32 - len(padded)))
    w = list(struct.unpack("<8I", bytes(padded)))
    for i in range(132):
        t = (w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ PHI ^ i) & MASK32
        w.append(_rol32(t, 11))
    pre = w[8:]  # 132 words
    round_keys: List[List[int]] = []
    for r in range(33):
        sb_idx = (3 - r) % 8
        rk = _apply_sbox_bitslice(SBOXES[sb_idx], pre[4 * r:4 * r + 4])
        round_keys.append(rk)
    return round_keys


class SerpentCipher(BlockCipher):
    """Serpent-128 / 192 / 256 32-round bitsliced SPN block cipher."""

    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes, rounds: int = 32):
        if len(key) not in (16, 24, 32):
            raise ValueError("Serpent key must be 16, 24, or 32 bytes")
        self.key_bytes = len(key)
        self.rounds = int(rounds)
        self.round_keys = expand_key(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Serpent block must be 16 bytes")
        x = list(struct.unpack("<4I", block))
        for r in range(self.rounds):
            rk = self.round_keys[r]
            x = [x[i] ^ rk[i] for i in range(4)]
            x = _apply_sbox_bitslice(SBOXES[r % 8], x)
            if r < self.rounds - 1:
                x = _linear_transform(x)
            else:
                rk_f = self.round_keys[self.rounds]
                x = [x[i] ^ rk_f[i] for i in range(4)]
        return struct.pack("<4I", *x)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Serpent block must be 16 bytes")
        x = list(struct.unpack("<4I", block))
        rk_f = self.round_keys[self.rounds]
        x = [x[i] ^ rk_f[i] for i in range(4)]
        for r in range(self.rounds - 1, -1, -1):
            if r < self.rounds - 1:
                x = _inv_linear_transform(x)
            x = _apply_sbox_bitslice(INV_SBOXES[r % 8], x)
            rk = self.round_keys[r]
            x = [x[i] ^ rk[i] for i in range(4)]
        return struct.pack("<4I", *x)
