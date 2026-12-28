"""SOSEMANUK stream cipher reference implementation (eSTREAM Software Portfolio Winner).

Designed by Côme Berbain, Olivier Billet, Anne Canteaut, Nicolas Courtois,
Henri Gilbert, Louis Goubin, Aline Gouget, Louis Granboulan, Cédric Lauradoux,
Marine Minier, Thomas Pornin & Hervé Sibert (eSTREAM Final Portfolio):
- 128..256-bit key, 128-bit IV
- Serpent-24 IV injection capturing intermediate states after rounds 12, 18, and 24
- 10-word GF(2^32) LFSR + 2-word nonlinear FSM + Serpent S2 bitsliced output.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .serpent import MASK32, PHI, SBOXES, _apply_sbox_bitslice, _linear_transform, _rol32

_M_CONST = 0x54655307


def _gf256_mul(a: int, b: int, poly: int = 0x1A9) -> int:
    # GF(2^8) modulo x^8 + x^7 + x^5 + x^3 + 1 (0x1A9)
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= poly & 0xFF
        b >>= 1
    return res


def _build_alpha_tables() -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
    """Precompute exact SOSEMANUK mul_alpha and div_alpha 256-entry 32-bit tables.

    In GF(2^32) = GF(2^8)[X] / (X^4 + beta^23 X^3 + beta^245 X^2 + beta^48 X + beta^239)
    where beta is root of x^8 + x^7 + x^5 + x^3 + 1 (0x1A9) in GF(2^8).
    """
    # Compute powers of beta = 0x02 in GF(2^8)/(0x1A9)
    pows = [1] * 256
    for i in range(1, 256):
        pows[i] = _gf256_mul(pows[i - 1], 2)
    b23 = pows[23]
    b245 = pows[245]
    b48 = pows[48]
    b239 = pows[239]
    # Inverse of beta^239 is beta^(255 - 239) = beta^16
    b_inv239 = pows[255 - 239]

    mul_a = []
    div_a = []
    for c in range(256):
        # mul_alpha reduces c * X^4 -> (c*b23) X^3 + (c*b245) X^2 + (c*b48) X + (c*b239)
        m3 = _gf256_mul(c, b23)
        m2 = _gf256_mul(c, b245)
        m1 = _gf256_mul(c, b48)
        m0 = _gf256_mul(c, b239)
        mul_a.append((m3 << 24) | (m2 << 16) | (m1 << 8) | m0)

        # div_alpha reduces c * X^-1: c = k * b239 => k = c * b239^-1,
        # and X^-1 = b239^-1 * (X^3 + b23 X^2 + b245 X + b48)
        k = _gf256_mul(c, b_inv239)
        d3 = k
        d2 = _gf256_mul(k, b23)
        d1 = _gf256_mul(k, b245)
        d0 = _gf256_mul(k, b48)
        div_a.append((d3 << 24) | (d2 << 16) | (d1 << 8) | d0)
    return tuple(mul_a), tuple(div_a)


_MUL_ALPHA, _DIV_ALPHA = _build_alpha_tables()


def _mul_a(x: int) -> int:
    return (((x << 8) & MASK32) ^ _MUL_ALPHA[(x >> 24) & 0xFF]) & MASK32


def _div_a(x: int) -> int:
    return ((x >> 8) ^ _DIV_ALPHA[x & 0xFF]) & MASK32


def _mux(cond: int, x: int, y: int) -> int:
    return y if (cond & 1) else x


def _trans(z: int) -> int:
    return _rol32((_M_CONST * z) & MASK32, 7)


def _serpent24_subkeys(key: bytes) -> List[List[int]]:
    """Expand 1..32-byte key into 25 4-word Serpent round keys (SOSEMANUK key schedule)."""
    padded = bytearray(key)
    if len(padded) < 32:
        padded.append(0x01)
        padded.extend(b"\x00" * (32 - len(padded)))
    w = list(struct.unpack("<8I", bytes(padded)))
    # Generate w[8..107] (100 words -> 25 round keys)
    for i in range(8, 108):
        val = w[i - 8] ^ w[i - 5] ^ w[i - 3] ^ w[i - 1] ^ PHI ^ (i - 8)
        w.append(_rol32(val & MASK32, 11))
    rks: List[List[int]] = []
    for r in range(25):
        sb = SBOXES[(3 - r) % 8]
        rks.append(_apply_sbox_bitslice(sb, w[8 + 4 * r : 12 + 4 * r]))
    return rks


class SosemanukCipher:
    """SOSEMANUK eSTREAM Software Portfolio Winner stream cipher (16..32B key, 16B IV)."""

    key_bytes = 16
    iv_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if not (1 <= len(key) <= 32):
            raise ValueError("SOSEMANUK key must be between 1 and 32 bytes")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "SOSEMANUK"
        self._rks = _serpent24_subkeys(key)
        self._s: List[int] = [0] * 10
        self._r1 = 0
        self._r2 = 0
        self._iv_setup()

    def _iv_setup(self) -> None:
        x = list(struct.unpack("<4I", self.nonce))
        y12 = y18 = y24 = [0, 0, 0, 0]
        for r in range(24):
            x = [x[j] ^ self._rks[r][j] for j in range(4)]
            x = _apply_sbox_bitslice(SBOXES[r % 8], x)
            x = _linear_transform(x)
            if r == 11:
                y12 = list(x)
            elif r == 17:
                y18 = list(x)
            elif r == 23:
                x = [x[j] ^ self._rks[24][j] for j in range(4)]
                y24 = list(x)
        # Official SOSEMANUK state loading from Y^12, Y^18, Y^24:
        # (s1..s4) = (Y24_3..Y24_0), (s5,s6) = (Y18_1,Y18_3), (s7..s10) = (Y12_3..Y12_0)
        self._s = [
            y24[3], y24[2], y24[1], y24[0],
            y18[1], y18[3],
            y12[3], y12[2], y12[1], y12[0],
        ]
        self._r1 = y18[0]
        self._r2 = y18[2]

    def _step_4words(self) -> List[int]:
        f_out = [0, 0, 0, 0]
        s_old = [0, 0, 0, 0]
        for i in range(4):
            s = self._s
            # FSM update
            new_r1 = (self._r2 + _mux(self._r1, s[1], s[1] ^ s[8])) & MASK32
            new_r2 = _trans(self._r1)
            self._r1, self._r2 = new_r1, new_r2
            f_out[i] = ((s[9] + self._r1) & MASK32) ^ self._r2
            s_old[i] = s[0]
            # LFSR update: s_{t+10} = s_{t+9} ^ div_a(s_{t+3}) ^ mul_a(s_t)
            nxt = (s[9] ^ _div_a(s[3]) ^ _mul_a(s[0])) & MASK32
            self._s = s[1:] + [nxt]
        # Serpent2 (S2) bitsliced output combined with delayed LFSR words
        v = _apply_sbox_bitslice(SBOXES[2], f_out)
        return [(v[i] ^ s_old[i]) & MASK32 for i in range(4)]

    def keystream(self, nbytes: int) -> bytes:
        c = SosemanukCipher(self.key, self.nonce, variant=self.variant)
        out = bytearray()
        while len(out) < nbytes:
            words = c._step_4words()
            out.extend(struct.pack("<4I", *words))
        return bytes(out[:nbytes])

    def encrypt(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    decrypt = encrypt

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt(bytes.fromhex(pt_hex)).hex()

    decrypt_hex = encrypt_hex
