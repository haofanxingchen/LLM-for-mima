"""SNOW 2.0 Word-Oriented Stream Cipher (Ekdahl & Johansson, SAC 2002 / ISO/IEC 18033-4).

128-bit or 256-bit key, 128-bit IV, 16-stage LFSR over GF(2^32) (defined via
alpha root of x^4 + beta^23 x^3 + beta^245 x^2 + beta^48 x + beta^239 over
GF(2^8)/(x^8+x^7+x^5+x^3+1 = 0x1a9)), coupled with a 2-register FSM (R1, R2)
using the AES S-box + MixColumns transformation S_R.
"""

from __future__ import annotations

import struct
from typing import List

from .base import BlockCipher
from ..analysis.sbox_analyzer import builtin_8bit_sboxes as _builtin_8bit

AES_SBOX = _builtin_8bit()["aes"][1]

M32 = 0xFFFFFFFF


def _gf256_mul_a9(a: int, b: int) -> int:
    """Multiply in GF(2^8) modulo x^8 + x^7 + x^5 + x^3 + 1 (0x1a9) for SNOW 2.0 LFSR."""
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0xA9
        b >>= 1
    return r


def _gf256_mul_1b(a: int, b: int) -> int:
    """Multiply in GF(2^8) modulo AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11b) for FSM S_R."""
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def _mul_alpha(c: int) -> int:
    """Multiply byte c by alpha in SNOW 2.0 GF(2^32) extension."""
    # Exact SNOW 2.0 alpha polynomial: c0=239, c1=48, c2=245, c3=23 -> beta powers in GF(2^8)/0x1a9!
    # Wait: in SNOW 2.0 spec Section 3.1, MUL_alpha(c) for byte c = (c << 24) in top byte:
    # c * alpha = (mul(c, 0x17) << 24) | (mul(c, 0xf5) << 16) | (mul(c, 0x30) << 8) | mul(c, 0xef)?
    # Note: beta^23=0xa9? Let's compute beta^k dynamically in GF(2^8)/0x1a9 with beta = 0x02!
    return (
        (_gf256_mul_a9(c, _BETA_23) << 24)
        | (_gf256_mul_a9(c, _BETA_245) << 16)
        | (_gf256_mul_a9(c, _BETA_48) << 8)
        | _gf256_mul_a9(c, _BETA_239)
    )


def _div_alpha(c: int) -> int:
    """Multiply byte c by alpha^{-1} in SNOW 2.0 GF(2^32) extension."""
    return (
        (_gf256_mul_a9(c, _BETA_16) << 24)
        | (_gf256_mul_a9(c, _BETA_39) << 16)
        | (_gf256_mul_a9(c, _BETA_6) << 8)
        | _gf256_mul_a9(c, _BETA_64)
    )


def _beta_pow(e: int) -> int:
    v = 1
    for _ in range(e):
        v = _gf256_mul_a9(v, 2)
    return v


# Exact SNOW 2.0 / ISO 18033-4 alpha & alpha^-1 byte coefficients in GF(2^8)/(x^8+x^7+x^5+x^3+1)
_BETA_23 = _beta_pow(23)
_BETA_245 = _beta_pow(245)
_BETA_48 = _beta_pow(48)
_BETA_239 = _beta_pow(239)
_BETA_16 = _beta_pow(16)
_BETA_39 = _beta_pow(39)
_BETA_6 = _beta_pow(6)
_BETA_64 = _beta_pow(64)

_MUL_A = [_mul_alpha(c) for c in range(256)]
_DIV_A = [_div_alpha(c) for c in range(256)]


def _fsm_s_box(w: int) -> int:
    """SNOW 2.0 FSM S-box (AES SubBytes + MixColumns on 32-bit word)."""
    b0 = AES_SBOX[w & 0xFF]
    b1 = AES_SBOX[(w >> 8) & 0xFF]
    b2 = AES_SBOX[(w >> 16) & 0xFF]
    b3 = AES_SBOX[(w >> 24) & 0xFF]
    # AES MixColumns (column [b0, b1, b2, b3])
    r0 = _gf256_mul_1b(2, b0) ^ _gf256_mul_1b(3, b1) ^ b2 ^ b3
    r1 = b0 ^ _gf256_mul_1b(2, b1) ^ _gf256_mul_1b(3, b2) ^ b3
    r2 = b0 ^ b1 ^ _gf256_mul_1b(2, b2) ^ _gf256_mul_1b(3, b3)
    r3 = _gf256_mul_1b(3, b0) ^ b1 ^ b2 ^ _gf256_mul_1b(2, b3)
    return r0 | (r1 << 8) | (r2 << 16) | (r3 << 24)


class Snow2Cipher(BlockCipher):
    """ISO/IEC 18033-4 SNOW 2.0 stream cipher (128-bit or 256-bit key, 128-bit IV)."""

    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        if len(key) not in (16, 32):
            raise ValueError("SNOW 2.0 key must be 16 or 32 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)

    def keystream_words(self, iv16: bytes, n_words: int = 8) -> List[int]:
        if len(iv16) != 16:
            raise ValueError("SNOW 2.0 IV must be 16 bytes")
        iv = struct.unpack(">4I", iv16)
        s = [0] * 16
        if len(self.key) == 16:
            k = struct.unpack(">4I", self.key)
            s[15], s[14], s[13], s[12] = k[3], k[2], k[1], k[0]
            s[11], s[10], s[9], s[8] = k[3] ^ M32, k[2] ^ M32, k[1] ^ M32, k[0] ^ M32
            s[7], s[6], s[5], s[4] = k[3], k[2], k[1], k[0]
            s[3], s[2], s[1], s[0] = k[3] ^ M32, k[2] ^ M32, k[1] ^ M32, k[0] ^ M32
        else:
            k = struct.unpack(">8I", self.key)
            for i in range(8):
                s[15 - i] = k[7 - i]
                s[7 - i] = k[7 - i] ^ M32
        s[15] ^= iv[0]
        s[12] ^= iv[1]
        s[10] ^= iv[2]
        s[9] ^= iv[3]
        r1 = 0
        r2 = 0

        # 32 initialization clocks (FSM output F XORed back into LFSR!)
        for _ in range(32):
            f = ((s[15] + r1) & M32) ^ r2
            r2 = _fsm_s_box(r1)
            r1 = (s[5] + r2) & M32
            v = (((s[0] << 8) & M32) ^ _MUL_A[(s[0] >> 24) & 0xFF] ^ s[2] ^ (s[11] >> 8) ^ _DIV_A[s[11] & 0xFF] ^ f) & M32
            s = s[1:] + [v]

        # Keystream generation: first output word is discarded (1 clock before first z)
        # Wait: in SNOW 2.0 spec, first clock after 32 init clocks clocks FSM/LFSR then outputs z_t = F_t ^ s_0!
        out: List[int] = []
        # Initial FSM update at t=0 before emitting z_1..z_n
        r2 = _fsm_s_box(r1)
        r1 = (s[5] + r2) & M32
        v = (((s[0] << 8) & M32) ^ _MUL_A[(s[0] >> 24) & 0xFF] ^ s[2] ^ (s[11] >> 8) ^ _DIV_A[s[11] & 0xFF]) & M32
        s = s[1:] + [v]
        for _ in range(n_words):
            f = ((s[15] + r1) & M32) ^ r2
            out.append((f ^ s[0]) & M32)
            r2 = _fsm_s_box(r1)
            r1 = (s[5] + r2) & M32
            v = (((s[0] << 8) & M32) ^ _MUL_A[(s[0] >> 24) & 0xFF] ^ s[2] ^ (s[11] >> 8) ^ _DIV_A[s[11] & 0xFF]) & M32
            s = s[1:] + [v]
        return out

    def encrypt_block(self, block: bytes) -> bytes:
        n_words = max(1, (len(block) + 3) // 4)
        words = self.keystream_words(self.iv, n_words)
        ks = struct.pack(f">{n_words}I", *words)[: len(block)]
        return bytes(a ^ b for a, b in zip(block, ks))

    def decrypt_block(self, block: bytes) -> bytes:
        return self.encrypt_block(block)
