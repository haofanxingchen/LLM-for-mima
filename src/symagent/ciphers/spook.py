"""Spook / Clyde-128 Masking-Friendly Tweakable Block Cipher (Bellizia et al., ToSC 2020 / NIST LWC R2).

128-bit block, 128-bit key, 128-bit tweak, 6 steps (12 rounds). Built as a
bitsliced LS-design with a 4-bit S-box (4 AND gates per 32-bit slice) and a
64-bit L-box linear diffusion layer achieving 16 active S-boxes per 2 rounds!
"""

from __future__ import annotations

import struct
from typing import List, Tuple

from .base import BlockCipher

M32 = 0xFFFFFFFF

# Official Clyde-128 4-bit S-box derived directly from ToSC 2020 Listing 1 (4 AND gates, exact bijection)
def _clyde_sbox_4bit(x: int) -> int:
    s0, s1, s2, s3 = (x >> 0) & 1, (x >> 1) & 1, (x >> 2) & 1, (x >> 3) & 1
    y1 = (s0 & s1) ^ s2
    y0 = (s3 & s0) ^ s1
    y3 = (y1 & s3) ^ s0
    y2 = (y0 & y1) ^ s3
    return y0 | (y1 << 1) | (y2 << 2) | (y3 << 3)


SBOX = [_clyde_sbox_4bit(x) for x in range(16)]
INV_SBOX = [0] * 16
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

# 12 round constants (4-bit vectors injected into bit 0 of each 32-bit slice, ToSC 2020)
_W_CONST = (
    (1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1),
    (1, 1, 0, 0), (0, 1, 1, 0), (0, 0, 1, 1), (1, 1, 0, 1),
    (1, 0, 1, 0), (0, 1, 0, 1), (1, 1, 1, 0), (0, 1, 1, 1),
)


def _rotr32(x: int, r: int) -> int:
    x &= M32
    return ((x >> r) | (x << (32 - r))) & M32


def _sbox_layer(s: List[int]) -> List[int]:
    """Official bitsliced Clyde-128 S-box (4 AND gates, ToSC 2020 Listing 1)."""
    s0, s1, s2, s3 = s
    y1 = (s0 & s1) ^ s2
    y0 = (s3 & s0) ^ s1
    y3 = (y1 & s3) ^ s0
    y2 = (y0 & y1) ^ s3
    return [y0 & M32, y1 & M32, y2 & M32, y3 & M32]


def _sbox_layer_inv(s: List[int]) -> List[int]:
    """Exact inverse of bitsliced Clyde-128 S-box."""
    y0, y1, y2, y3 = s
    s3 = (y0 & y1) ^ y2
    s0 = (y1 & s3) ^ y3
    s1 = (s3 & s0) ^ y0
    s2 = (s0 & s1) ^ y1
    return [s0 & M32, s1 & M32, s2 & M32, s3 & M32]


def _lbox_pair(x: int, y: int) -> Tuple[int, int]:
    """Official Clyde-128 64-bit L-box (ToSC 2020 Listing 2)."""
    a = x ^ _rotr32(x, 12)
    b = y ^ _rotr32(y, 12)
    a ^= _rotr32(a, 3)
    b ^= _rotr32(b, 3)
    a ^= _rotr32(x, 17)
    b ^= _rotr32(y, 17)
    c = a ^ _rotr32(a, 31)
    d = b ^ _rotr32(b, 31)
    a ^= _rotr32(d, 26)
    b ^= _rotr32(c, 25)
    a ^= _rotr32(c, 15)
    b ^= _rotr32(d, 15)
    return a & M32, b & M32


def _lbox_pair_inv(x: int, y: int) -> Tuple[int, int]:
    """Official exact inverse of Clyde-128 64-bit L-box (ToSC 2020 Listing 3)."""
    a = x ^ _rotr32(x, 25)
    b = y ^ _rotr32(y, 25)
    c = x ^ _rotr32(a, 31)
    d = y ^ _rotr32(b, 31)
    c ^= _rotr32(a, 20)
    d ^= _rotr32(b, 20)
    a = c ^ _rotr32(c, 31)
    b = d ^ _rotr32(d, 31)
    c ^= _rotr32(b, 26)
    d ^= _rotr32(a, 25)
    a ^= _rotr32(c, 17)
    b ^= _rotr32(d, 17)
    a = _rotr32(a, 16)
    b = _rotr32(b, 16)
    return a & M32, b & M32


def _tweakey_schedule(key16: bytes, tweak16: bytes) -> List[List[int]]:
    """Spook/Clyde-128 3-state cyclic tweakey schedule (TK0, TK1, TK2)."""
    k = list(struct.unpack("<4I", key16))
    t = list(struct.unpack("<4I", tweak16))
    tk0 = [k[i] ^ t[i] for i in range(4)]
    tk1 = [k[0] ^ t[0] ^ t[2], k[1] ^ t[1] ^ t[3], k[2] ^ t[0], k[3] ^ t[1]]
    tk2 = [k[0] ^ t[2], k[1] ^ t[3], k[2] ^ t[0] ^ t[2], k[3] ^ t[1] ^ t[3]]
    return [tk0, tk1, tk2]


def clyde128_encrypt(key16: bytes, tweak16: bytes, block16: bytes, steps: int = 6) -> bytes:
    """Encrypt 16-byte block under Clyde-128 (6 steps = 12 rounds)."""
    if len(key16) != 16 or len(tweak16) != 16 or len(block16) != 16:
        raise ValueError("Clyde-128 requires 16-byte key, tweak, and block")
    tks = _tweakey_schedule(key16, tweak16)
    st = list(struct.unpack("<4I", block16))
    st = [st[i] ^ tks[0][i] for i in range(4)]
    for s_idx in range(steps):
        for rho in (0, 1):
            r_idx = 2 * s_idx + rho
            st = _sbox_layer(st)
            st[0], st[1] = _lbox_pair(st[0], st[1])
            st[2], st[3] = _lbox_pair(st[2], st[3])
            w = _W_CONST[r_idx % len(_W_CONST)]
            for i in range(4):
                st[i] ^= w[i]
        tk = tks[(s_idx + 1) % 3]
        st = [st[i] ^ tk[i] for i in range(4)]
    return struct.pack("<4I", *st)


def clyde128_decrypt(key16: bytes, tweak16: bytes, block16: bytes, steps: int = 6) -> bytes:
    """Exact inverse decryption of Clyde-128."""
    if len(key16) != 16 or len(tweak16) != 16 or len(block16) != 16:
        raise ValueError("Clyde-128 requires 16-byte key, tweak, and block")
    tks = _tweakey_schedule(key16, tweak16)
    st = list(struct.unpack("<4I", block16))
    for s_idx in range(steps - 1, -1, -1):
        tk = tks[(s_idx + 1) % 3]
        st = [st[i] ^ tk[i] for i in range(4)]
        for rho in (1, 0):
            r_idx = 2 * s_idx + rho
            w = _W_CONST[r_idx % len(_W_CONST)]
            for i in range(4):
                st[i] ^= w[i]
            st[0], st[1] = _lbox_pair_inv(st[0], st[1])
            st[2], st[3] = _lbox_pair_inv(st[2], st[3])
            st = _sbox_layer_inv(st)
    st = [st[i] ^ tks[0][i] for i in range(4)]
    return struct.pack("<4I", *st)


class SpookCipher(BlockCipher):
    """SymAgent adapter for Spook's Clyde-128 TBC (16B key, 16B nonce/tweak, 16B block)."""

    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        self.key = key
        self.tweak = nonce if len(nonce) == 16 else bytes(16)

    def encrypt_block(self, block: bytes) -> bytes:
        return clyde128_encrypt(self.key, self.tweak, block)

    def decrypt_block(self, block: bytes) -> bytes:
        return clyde128_decrypt(self.key, self.tweak, block)
