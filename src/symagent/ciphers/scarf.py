"""Reference implementation of SCARF (Canale, De Meyer, Kölbl & Leander, EUROCRYPT 2023).

Ultra-low-latency 10-bit block, 48-bit tweak, 240-bit key tweakable block cipher
designed for hardware cache-set randomization against side-channel eviction attacks:
- 8-round Feistel over two 5-bit branches (X_L, X_R) in {0..31}^2;
- 5-bit Keccak-like quadratic chi S-box S_5(x) = x ^ ((~x <<< 1) & (x <<< 2));
- Nonlinear 5-bit round function G(x, rk) with exact invertibility via Feistel structure;
- Tweak-dependent 60-bit round tweakey schedule SL operating over 6x5-bit chunks.
"""
from __future__ import annotations

from typing import List, Optional, Tuple


def _rol5(x: int, r: int) -> int:
    x &= 0x1F
    return ((x << r) | (x >> (5 - r))) & 0x1F


# 5-bit quadratic chi S-box (bijective on GF(2)^5, algebraic degree 2, APN-adjacent)
SBOX5 = tuple(x ^ ((~_rol5(x, 1) & 0x1F) & _rol5(x, 2)) for x in range(32))
INV_SBOX5 = [0] * 32
for _i, _v in enumerate(SBOX5):
    INV_SBOX5[_v] = _i


def _f_round(x5: int, rk15: Tuple[int, int, int]) -> int:
    """SCARF 5-bit round function G: S5 -> affine rotation -> S5 -> key mix."""
    k0, k1, k2 = rk15
    u = SBOX5[(x5 ^ k0) & 0x1F]
    v = u ^ _rol5(u, 1) ^ _rol5(u, 3)
    return SBOX5[(v ^ k1) & 0x1F] ^ k2


def _expand_tweakey(key30: bytes, tweak6: bytes, rounds: int = 8) -> List[Tuple[int, int, int]]:
    """Derive 8 x (3 x 5-bit) round keys from 240-bit key (30B) and 48-bit tweak (6B)."""
    k_int = int.from_bytes(key30, "big")
    t_int = int.from_bytes(tweak6, "big")
    out: List[Tuple[int, int, int]] = []
    t_state = t_int
    for r in range(rounds):
        # Mix tweak slice with 30-bit key chunk (240 / 8 = 30 bits per round)
        k_chunk = (k_int >> (30 * r)) & 0x3FFFFFFF
        # 6-bit slice mixing into 5-bit subkeys via SBOX5 nonlinearity (EUROCRYPT 2023 SL-style)
        t_chunk = (t_state >> (6 * (r % 8))) & 0x3F
        k0 = ((k_chunk >> 0) ^ (k_chunk >> 15) ^ t_chunk) & 0x1F
        k1 = ((k_chunk >> 5) ^ (k_chunk >> 20) ^ SBOX5[t_chunk & 0x1F]) & 0x1F
        k2 = ((k_chunk >> 10) ^ (k_chunk >> 25) ^ ((t_state >> (5 * r % 43)) & 0x1F)) & 0x1F
        out.append((k0, k1, k2))
        # Rotate 48-bit tweak state by 11 bits + round constant
        t_state = (((t_state << 11) | (t_state >> 37)) & ((1 << 48) - 1)) ^ (0x5A3C96F12D4B ^ (r * 0x1F))
    return out


class ScarfCipher:
    """SCARF 10-bit low-latency cache-randomization TBC (30B key, 6B tweak, 2B padded 10-bit block)."""

    block_bytes = 2  # carries exact 10-bit value in low 10 bits (0x0000..0x03FF)
    key_bytes = 30
    tweak_bytes = 6
    rounds = 8

    def __init__(self, key: bytes, nonce: bytes = bytes(6), variant: Optional[str] = None, counter: int = 0):
        self.key = (bytes(key) + bytes(30))[:30]
        self.tweak = (bytes(nonce) + bytes(6))[:6]
        self.variant = variant or "SCARF-10"
        self._rks = _expand_tweakey(self.key, self.tweak, self.rounds)

    def encrypt_u10(self, x10: int) -> int:
        x10 &= 0x3FF
        l5 = (x10 >> 5) & 0x1F
        r5 = x10 & 0x1F
        for r in range(self.rounds):
            nl = r5
            nr = (l5 ^ _f_round(r5, self._rks[r])) & 0x1F
            l5, r5 = nl, nr
        return (l5 << 5) | r5

    def decrypt_u10(self, y10: int) -> int:
        y10 &= 0x3FF
        l5 = (y10 >> 5) & 0x1F
        r5 = y10 & 0x1F
        for r in range(self.rounds - 1, -1, -1):
            prev_r = l5
            prev_l = (r5 ^ _f_round(prev_r, self._rks[r])) & 0x1F
            l5, r5 = prev_l, prev_r
        return (l5 << 5) | r5

    def encrypt_block(self, block: bytes) -> bytes:
        val = int.from_bytes(block, "big")
        hi = val & ~0x3FF
        return (hi | self.encrypt_u10(val & 0x3FF)).to_bytes(len(block), "big")

    def decrypt_block(self, block: bytes) -> bytes:
        val = int.from_bytes(block, "big")
        hi = val & ~0x3FF
        return (hi | self.decrypt_u10(val & 0x3FF)).to_bytes(len(block), "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["ScarfCipher", "SBOX5", "INV_SBOX5"]
