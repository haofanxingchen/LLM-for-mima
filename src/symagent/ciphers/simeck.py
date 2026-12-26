"""Simeck lightweight Feistel block cipher family (Yang et al., CHES 2015).

Supports Simeck32/64 (32 rounds), Simeck48/96 (36 rounds), and Simeck64/128 (44 rounds).
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from .base import BlockCipher

SIMECK_VARIANTS = {
    "SIMECK32/64": (16, 32, 0x9A42BB1F),       # z_0 (period 31, 5-bit LFSR x^5 + x^2 + 1)
    "SIMECK48/96": (24, 36, 0x9A42BB1F),       # z_0 (period 31)
    "SIMECK64/128": (32, 44, 0x938BCA3083F),   # z_1 (period 63, 6-bit LFSR x^6 + x + 1)
}


def _lfsr_sequence(bits: int, length: int) -> List[int]:
    """Generate the Simeck round constant bit sequence z_0 (5-bit) or z_1 (6-bit)."""
    if bits == 5:
        state = [1, 1, 1, 1, 1]
        out: List[int] = []
        for _ in range(length):
            out.append(state[0])
            fb = state[0] ^ state[2]
            state = state[1:] + [fb]
        return out
    state = [1, 1, 1, 1, 1, 1]
    out = []
    for _ in range(length):
        out.append(state[0])
        fb = state[0] ^ state[1]
        state = state[1:] + [fb]
    return out


def _rotl(x: int, n: int, w: int, mask: int) -> int:
    return ((x << n) | (x >> (w - n))) & mask


def _f_func(x: int, w: int, mask: int) -> int:
    return (x & _rotl(x, 5, w, mask)) ^ _rotl(x, 1, w, mask)


class SimeckCipher(BlockCipher):
    """Simeck 2n/4n lightweight Feistel block cipher."""

    def __init__(self, key: bytes, variant: Optional[str] = None):
        v = (variant or "").upper().replace(" ", "")
        if not v:
            if len(key) == 8:
                v = "SIMECK32/64"
            elif len(key) == 12:
                v = "SIMECK48/96"
            elif len(key) == 16:
                v = "SIMECK64/128"
            else:
                raise ValueError("Simeck key must be 8, 12, or 16 bytes")
        if v not in SIMECK_VARIANTS:
            raise ValueError(f"unsupported Simeck variant: {variant}")
        word_bits, rounds, _ = SIMECK_VARIANTS[v]
        expected_key_bytes = (4 * word_bits) // 8
        if len(key) != expected_key_bytes:
            raise ValueError(f"{v} requires a {expected_key_bytes}-byte key")
        self.variant = v
        self.word_bits = word_bits
        self.word_bytes = word_bits // 8
        self.block_bytes = 2 * self.word_bytes
        self.key_bytes = expected_key_bytes
        self.rounds = rounds
        self.mask = (1 << word_bits) - 1
        self.key = key
        self.round_keys = self._expand_key(key)

    def _expand_key(self, key: bytes) -> List[int]:
        wb = self.word_bytes
        w = self.word_bits
        m = self.mask
        # Big-endian words t3, t2, t1, t0 -> state (t2, t1, t0, k0)
        words = [int.from_bytes(key[i * wb : (i + 1) * wb], "big") for i in range(4)]
        t2, t1, t0, k0 = words[0], words[1], words[2], words[3]
        z = _lfsr_sequence(6 if w == 32 else 5, self.rounds)
        c = m ^ 3  # 2^n - 4
        rks: List[int] = []
        for i in range(self.rounds):
            rks.append(k0)
            new_t2 = (_f_func(t0, w, m) ^ k0 ^ c ^ z[i]) & m
            t2, t1, t0, k0 = new_t2, t2, t1, t0
        return rks

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"{self.variant} block must be {self.block_bytes} bytes")
        wb = self.word_bytes
        w = self.word_bits
        m = self.mask
        left = int.from_bytes(block[:wb], "big")
        right = int.from_bytes(block[wb:], "big")
        r = self.rounds if rounds is None else rounds
        for i in range(r):
            left, right = (right ^ _f_func(left, w, m) ^ self.round_keys[i]) & m, left
        return left.to_bytes(wb, "big") + right.to_bytes(wb, "big")

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"{self.variant} block must be {self.block_bytes} bytes")
        wb = self.word_bytes
        w = self.word_bits
        m = self.mask
        left = int.from_bytes(block[:wb], "big")
        right = int.from_bytes(block[wb:], "big")
        r = self.rounds if rounds is None else rounds
        for i in range(r - 1, -1, -1):
            left, right = right, (left ^ _f_func(right, w, m) ^ self.round_keys[i]) & m
        return left.to_bytes(wb, "big") + right.to_bytes(wb, "big")
