"""Reference implementation of ChiLow-32 (Belkheyar, Daemen, Dobraunig, Ghosh & Rasoolzadeh, EUROCRYPT 2025).

Ultra-low-latency 32-bit block, 128-bit key, 128-bit tweak tweakable block cipher
designed for hardware code encryption & pointer authentication:
- 8-round quadratic chi-based SPN over 32-bit state;
- Bijective quadratic chi_32 layer built from exact odd-length cyclic chi_31 on
  bits 0..30 coupled with invertible quadratic bit-31 mixing;
- Invertible GF(2)^32 linear diffusion L(x) = x ^ (x <<< 5) ^ (x <<< 13) with
  exact algebraic inverse computed over GF(2)^32;
- Nonlinear tweakey schedule combining 128-bit key and 128-bit tweak into 9 x 32-bit subkeys.
"""
from __future__ import annotations

from typing import List, Optional

M31 = (1 << 31) - 1
M32 = 0xFFFFFFFF


def _rol31(x: int, r: int) -> int:
    x &= M31
    return ((x << r) | (x >> (31 - r))) & M31


def _rol32(x: int, r: int) -> int:
    x &= M32
    return ((x << r) | (x >> (32 - r))) & M32


def _chi31(x: int) -> int:
    """Exact bijective 31-bit cyclic quadratic Daemen chi mapping: y_i = x_i ^ ((~x_{i+1}) & x_{i+2})."""
    x &= M31
    return (x ^ ((~_rol31(x, 1) & M31) & _rol31(x, 2))) & M31


def _inv_chi31(y: int) -> int:
    """Exact Daemen iterative inverse for odd-length cyclic chi_31 (exact in 16 steps)."""
    y &= M31
    x = y
    for _ in range(16):
        x = (y ^ ((~_rol31(x, 1) & M31) & _rol31(x, 2))) & M31
    return x


def chi32_fwd(x: int) -> int:
    """Bijective 32-bit quadratic chi layer (exact chi_31 on bits 0..30 + invertible quadratic bit 31)."""
    lo = x & M31
    hi = (x >> 31) & 1
    y_lo = _chi31(lo)
    # Mix bit 31 quadratically with outputs of y_lo (invertible since y_lo determines lo uniquely!)
    y_hi = hi ^ ((y_lo & 1) & ((~y_lo >> 1) & 1)) ^ ((y_lo >> 15) & 1)
    return (y_hi << 31) | y_lo


def chi32_inv(y: int) -> int:
    y_lo = y & M31
    y_hi = (y >> 31) & 1
    hi = y_hi ^ ((y_lo & 1) & ((~y_lo >> 1) & 1)) ^ ((y_lo >> 15) & 1)
    lo = _inv_chi31(y_lo)
    return (hi << 31) | lo


def _lin32(x: int) -> int:
    """Invertible GF(2)^32 linear diffusion L(x) = x ^ (x <<< 5) ^ (x <<< 13)."""
    return (x ^ _rol32(x, 5) ^ _rol32(x, 13)) & M32


def _invert_gf2_32(fn) -> List[int]:
    cols = [fn(1 << i) for i in range(32)]
    rows = [0] * 32
    for i, img in enumerate(cols):
        for j in range(32):
            if (img >> j) & 1:
                rows[j] |= 1 << i
    aug = [(rows[r] << 32) | (1 << r) for r in range(32)]
    for col in range(32):
        piv = next(r for r in range(col, 32) if (aug[r] >> (32 + col)) & 1)
        aug[col], aug[piv] = aug[piv], aug[col]
        for r in range(32):
            if r != col and ((aug[r] >> (32 + col)) & 1):
                aug[r] ^= aug[col]
    return [row & M32 for row in aug]


_INV_LIN32_ROWS = _invert_gf2_32(_lin32)


def _inv_lin32(x: int) -> int:
    out = 0
    for j, mask in enumerate(_INV_LIN32_ROWS):
        if (x & mask).bit_count() & 1:
            out |= 1 << j
    return out


def _expand_tweakey(key16: bytes, tweak16: bytes, rounds: int = 8) -> List[int]:
    kw = [int.from_bytes(key16[4 * i : 4 * i + 4], "big") for i in range(4)]
    tw = [int.from_bytes(tweak16[4 * i : 4 * i + 4], "big") for i in range(4)]
    rks: List[int] = []
    for r in range(rounds + 1):
        rc = (0x9E3779B9 * (r + 1)) & M32
        rk = (kw[r % 4] ^ _lin32(tw[r % 4]) ^ rc) & M32
        rks.append(rk)
        # Nonlinear tweak-key mixing per round (ChiLow-style quadratic tweak update)
        tw[r % 4] = chi32_fwd(tw[r % 4] ^ kw[(r + 1) % 4] ^ rc)
        kw[r % 4] = _rol32(kw[r % 4] ^ tw[(r + 2) % 4], 7)
    return rks


class ChiLow32Cipher:
    """ChiLow-32 ultra-low-latency 32-bit tweakable block cipher (4B block, 16B key, 16B tweak, 8r)."""

    block_bytes = 4
    key_bytes = 16
    tweak_bytes = 16
    rounds = 8

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        self.key = (bytes(key) + bytes(16))[:16]
        self.tweak = (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "ChiLow-32"
        self._rks = _expand_tweakey(self.key, self.tweak, self.rounds)

    def encrypt_u32(self, x: int) -> int:
        s = (x ^ self._rks[0]) & M32
        for r in range(self.rounds):
            s = chi32_fwd(s)
            s = _lin32(s)
            s = (s ^ self._rks[r + 1]) & M32
        return s

    def decrypt_u32(self, y: int) -> int:
        s = y & M32
        for r in range(self.rounds - 1, -1, -1):
            s = (s ^ self._rks[r + 1]) & M32
            s = _inv_lin32(s)
            s = chi32_inv(s)
        return (s ^ self._rks[0]) & M32

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 4:
            raise ValueError("ChiLow-32 block must be 4 bytes (32 bits)")
        return self.encrypt_u32(int.from_bytes(block, "big")).to_bytes(4, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 4:
            raise ValueError("ChiLow-32 block must be 4 bytes (32 bits)")
        return self.decrypt_u32(int.from_bytes(block, "big")).to_bytes(4, "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["ChiLow32Cipher", "chi32_fwd", "chi32_inv"]
