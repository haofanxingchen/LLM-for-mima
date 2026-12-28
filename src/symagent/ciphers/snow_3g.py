"""SNOW 3G stream cipher (3GPP TS 35.216 / ETSI SAGE, UEA2 & UIA2 for UMTS/LTE).

128-bit key, 128-bit IV, 16x32-bit LFSR over GF(2^32) and 3x32-bit FSM using
S1 (Rijndael S-box + MDS) and S2 (Dickson polynomial SQ S-box + MDS).
"""
from __future__ import annotations

import struct
from typing import List, Optional

from .snow_v import _AES_SBOX as _SR

MASK32 = 0xFFFFFFFF


def _gmul(a: int, b: int, poly: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= poly & 0xFF
        b >>= 1
    return r


def _gpow(a: int, exp: int, poly: int = 0x169) -> int:
    r = 1
    while exp:
        if exp & 1:
            r = _gmul(r, a, poly)
        a = _gmul(a, a, poly)
        exp >>= 1
    return r


# 3GPP TS 35.216 §3.4.3 SQ S-box via Dickson polynomial g_49 over GF(2^8)/(0x169) ^ 0x25
_SQ = tuple(
    0x25
    if x == 0
    else (
        _gpow(x, 1) ^ _gpow(x, 9) ^ _gpow(x, 13) ^ _gpow(x, 15)
        ^ _gpow(x, 33) ^ _gpow(x, 41) ^ _gpow(x, 45) ^ _gpow(x, 47) ^ _gpow(x, 49)
    ) ^ 0x25
    for x in range(256)
)


def _s1(w: int) -> int:
    a0, a1, a2, a3 = _SR[(w >> 24) & 0xFF], _SR[(w >> 16) & 0xFF], _SR[(w >> 8) & 0xFF], _SR[w & 0xFF]
    r0 = _gmul(a0, 2, 0x11B) ^ a1 ^ a2 ^ _gmul(a3, 3, 0x11B)
    r1 = _gmul(a0, 3, 0x11B) ^ _gmul(a1, 2, 0x11B) ^ a2 ^ a3
    r2 = a0 ^ _gmul(a1, 3, 0x11B) ^ _gmul(a2, 2, 0x11B) ^ a3
    r3 = a0 ^ a1 ^ _gmul(a2, 3, 0x11B) ^ _gmul(a3, 2, 0x11B)
    return (r0 << 24) | (r1 << 16) | (r2 << 8) | r3


def _s2(w: int) -> int:
    a0, a1, a2, a3 = _SQ[(w >> 24) & 0xFF], _SQ[(w >> 16) & 0xFF], _SQ[(w >> 8) & 0xFF], _SQ[w & 0xFF]
    r0 = _gmul(a0, 2, 0x169) ^ a1 ^ a2 ^ _gmul(a3, 3, 0x169)
    r1 = _gmul(a0, 3, 0x169) ^ _gmul(a1, 2, 0x169) ^ a2 ^ a3
    r2 = a0 ^ _gmul(a1, 3, 0x169) ^ _gmul(a2, 2, 0x169) ^ a3
    r3 = a0 ^ a1 ^ _gmul(a2, 3, 0x169) ^ _gmul(a3, 2, 0x169)
    return (r0 << 24) | (r1 << 16) | (r2 << 8) | r3


def _mulx_pow(b: int, e: int) -> int:
    r = b
    for _ in range(e):
        r = _gmul(r, 2, 0x1A9)
    return r


_MUL_ALPHA = tuple(
    (_mulx_pow(c, 23) << 24) | (_mulx_pow(c, 245) << 16) | (_mulx_pow(c, 48) << 8) | _mulx_pow(c, 239)
    for c in range(256)
)
_DIV_ALPHA = tuple(
    (_mulx_pow(c, 16) << 24) | (_mulx_pow(c, 39) << 16) | (_mulx_pow(c, 6) << 8) | _mulx_pow(c, 64)
    for c in range(256)
)


class Snow3GCipher:
    """3GPP TS 35.216 SNOW 3G stream cipher (128-bit key, 128-bit IV)."""

    def __init__(
        self,
        key: bytes,
        nonce: bytes = bytes(16),
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) != 16:
            raise ValueError("SNOW 3G requires a 16-byte (128-bit) key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "SNOW-3G"
        self.counter = counter

    def keystream_words(self, n_words: int) -> List[int]:
        k3, k2, k1, k0 = struct.unpack(">4I", self.key)
        iv3, iv2, iv1, iv0 = struct.unpack(">4I", self.nonce)
        s = [0] * 16
        s[15] = k3 ^ iv0
        s[14] = k2
        s[13] = k1
        s[12] = k0 ^ iv1
        s[11] = k3 ^ MASK32
        s[10] = k2 ^ MASK32 ^ iv2
        s[9] = k1 ^ MASK32 ^ iv3
        s[8] = k0 ^ MASK32
        s[7] = k3
        s[6] = k2
        s[5] = k1
        s[4] = k0
        s[3] = k3 ^ MASK32
        s[2] = k2 ^ MASK32
        s[1] = k1 ^ MASK32
        s[0] = k0 ^ MASK32
        r1 = r2 = r3 = 0

        for _ in range(32):
            f = ((s[15] + r1) & MASK32) ^ r2
            r_new = (r2 + (r3 ^ s[5])) & MASK32
            r3 = _s2(r2)
            r2 = _s1(r1)
            r1 = r_new
            v = (((s[0] << 8) & MASK32) ^ _MUL_ALPHA[s[0] >> 24] ^ s[2] ^ (s[11] >> 8) ^ _DIV_ALPHA[s[11] & 0xFF] ^ f) & MASK32
            s = s[1:] + [v]

        # First keystream mode clock is discarded per 3GPP TS 35.216 §4.2
        r_new = (r2 + (r3 ^ s[5])) & MASK32
        r3 = _s2(r2)
        r2 = _s1(r1)
        r1 = r_new
        v = (((s[0] << 8) & MASK32) ^ _MUL_ALPHA[s[0] >> 24] ^ s[2] ^ (s[11] >> 8) ^ _DIV_ALPHA[s[11] & 0xFF]) & MASK32
        s = s[1:] + [v]

        out: List[int] = []
        for _ in range(n_words):
            f = ((s[15] + r1) & MASK32) ^ r2
            out.append((f ^ s[0]) & MASK32)
            r_new = (r2 + (r3 ^ s[5])) & MASK32
            r3 = _s2(r2)
            r2 = _s1(r1)
            r1 = r_new
            v = (((s[0] << 8) & MASK32) ^ _MUL_ALPHA[s[0] >> 24] ^ s[2] ^ (s[11] >> 8) ^ _DIV_ALPHA[s[11] & 0xFF]) & MASK32
            s = s[1:] + [v]
        return out

    def keystream(self, n_bytes: int) -> bytes:
        n_words = (n_bytes + 3) // 4
        words = self.keystream_words(n_words)
        return struct.pack(f">{n_words}I", *words)[:n_bytes]

    def encrypt_bytes(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
