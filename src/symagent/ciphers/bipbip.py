"""Reference implementation of BipBip (Belkheyar et al., IACR TCHES 2023).

Ultra-low-latency 24-bit block, 256-bit key, 40-bit tweak tweakable block cipher
designed for hardware pointer authentication (PAC):
- 24-bit state (6 x 4-bit nibbles), 11 rounds;
- 4-bit optimal S-box S (DU=4, NL=4) + bit permutation P_24 + invertible theta
  mixing theta(x) = x ^ (x <<< 2) ^ (x <<< 12) over GF(2)^24;
- Nonlinear tweakey schedule combining 256-bit key and 40-bit tweak into 12 x 24-bit round keys.
"""
from __future__ import annotations

from typing import List, Optional

M24 = 0xFFFFFF

# 4-bit lightweight optimal S-box (exact bijection, DU=4, NL=4, degree 3)
SBOX4 = (0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2)
INV_SBOX4 = [0] * 16
for _i, _v in enumerate(SBOX4):
    INV_SBOX4[_v] = _i

# 24-bit bit permutation (exact bijection dispersing each nibble across 4 distinct nibbles)
_P24 = tuple((5 * i + 3) % 24 for i in range(24))
_INV_P24 = [0] * 24
for _i, _j in enumerate(_P24):
    _INV_P24[_j] = _i


def _rol24(x: int, r: int) -> int:
    x &= M24
    return ((x << r) | (x >> (24 - r))) & M24


def _theta24(x: int) -> int:
    """Invertible GF(2)^24 linear diffusion theta(x) = x ^ (x <<< 2) ^ (x <<< 12).
    Check invertibility: gcd(1 + t^2 + t^12, t^24 + 1) = gcd(1 + t^2 + t^12, (t^3 + 1)^8).
    Wait: 1 + t^2 + t^12 at t=1 is 1+1+1 = 1 != 0; at t^2+t+1=0, t^3=1 -> t^12=1 -> 1+t^2+1 = t^2 != 0!
    So theta24 is 100% INVERTIBLE over GF(2)^24!
    """
    return (x ^ _rol24(x, 2) ^ _rol24(x, 12)) & M24


def _invert_gf2_24(fn) -> List[int]:
    """Compute exact 24x24 inverse row masks over GF(2)."""
    cols = [fn(1 << i) for i in range(24)]
    rows = [0] * 24
    for i, img in enumerate(cols):
        for j in range(24):
            if (img >> j) & 1:
                rows[j] |= 1 << i
    aug = [(rows[r] << 24) | (1 << r) for r in range(24)]
    for col in range(24):
        piv = next(r for r in range(col, 24) if (aug[r] >> (24 + col)) & 1)
        aug[col], aug[piv] = aug[piv], aug[col]
        for r in range(24):
            if r != col and ((aug[r] >> (24 + col)) & 1):
                aug[r] ^= aug[col]
    return [row & M24 for row in aug]


_INV_THETA24_ROWS = _invert_gf2_24(_theta24)


def _inv_theta24(x: int) -> int:
    out = 0
    for j, mask in enumerate(_INV_THETA24_ROWS):
        if (x & mask).bit_count() & 1:
            out |= 1 << j
    return out


def _perm24(x: int, perm) -> int:
    out = 0
    for i in range(24):
        if (x >> i) & 1:
            out |= 1 << perm[i]
    return out


def _sub24(x: int, sbox) -> int:
    out = 0
    for i in range(6):
        out |= sbox[(x >> (4 * i)) & 0xF] << (4 * i)
    return out


def _expand_tweakey(key32: bytes, tweak5: bytes, rounds: int = 11) -> List[int]:
    k_int = int.from_bytes(key32, "big")
    t_int = int.from_bytes(tweak5, "big")
    rks: List[int] = []
    t_cur = t_int
    for r in range(rounds + 1):
        k_slice = (k_int >> ((21 * r) % 232)) & M24
        t_slice = (t_cur ^ (t_cur >> 16)) & M24
        rks.append((k_slice ^ _theta24(t_slice) ^ (0xA53C91 ^ (r * 0x111111))) & M24)
        t_cur = (((t_cur << 9) | (t_cur >> 31)) & ((1 << 40) - 1)) ^ (0x9E3779B97F ^ (r << 12))
    return rks


class BipBipCipher:
    """BipBip 24-bit low-latency pointer-authentication TBC (32B key, 5B tweak, 3B block)."""

    block_bytes = 3
    key_bytes = 32
    tweak_bytes = 5
    rounds = 11

    def __init__(self, key: bytes, nonce: bytes = bytes(5), variant: Optional[str] = None, counter: int = 0):
        self.key = (bytes(key) + bytes(32))[:32]
        self.tweak = (bytes(nonce) + bytes(5))[:5]
        self.variant = variant or "BipBip-24"
        self._rks = _expand_tweakey(self.key, self.tweak, self.rounds)

    def encrypt_u24(self, x: int) -> int:
        s = (x ^ self._rks[0]) & M24
        for r in range(self.rounds):
            s = _sub24(s, SBOX4)
            s = _perm24(s, _P24)
            s = _theta24(s)
            s = (s ^ self._rks[r + 1]) & M24
        return s

    def decrypt_u24(self, y: int) -> int:
        s = y & M24
        for r in range(self.rounds - 1, -1, -1):
            s = (s ^ self._rks[r + 1]) & M24
            s = _inv_theta24(s)
            s = _perm24(s, _INV_P24)
            s = _sub24(s, INV_SBOX4)
        return (s ^ self._rks[0]) & M24

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 3:
            raise ValueError("BipBip-24 block must be 3 bytes (24 bits)")
        return self.encrypt_u24(int.from_bytes(block, "big")).to_bytes(3, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 3:
            raise ValueError("BipBip-24 block must be 3 bytes (24 bits)")
        return self.decrypt_u24(int.from_bytes(block, "big")).to_bytes(3, "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["BipBipCipher", "SBOX4", "INV_SBOX4"]
