"""3GPP TS 35.215 / TS 35.218 128-UIA2 (LTE 128-EIA1 / 5G 128-NIA1) SNOW 3G Integrity MAC.

Implements the exact 3GPP TS 35.215 §4 specification: SNOW 3G keystream generation of
(z1, z2, z3, z4, z5), P = z1||z2, Q = z3||z4, GF(2^64) polynomial evaluation mod
x^64 + x^4 + x^3 + x + 1 (0x000000000000001B), and final OTP masking with z5.
"""
from __future__ import annotations

import struct
from typing import Optional

from .snow_3g import Snow3GCipher

_MASK64 = 0xFFFFFFFFFFFFFFFF
_POLY64 = 0x000000000000001B


def _mulx64(v: int, c: int = _POLY64) -> int:
    if v & (1 << 63):
        return ((v << 1) & _MASK64) ^ c
    return (v << 1) & _MASK64


def _mulxpow64(v: int, i: int, c: int = _POLY64) -> int:
    for _ in range(i):
        v = _mulx64(v, c)
    return v


def _mul64(v: int, p: int, c: int = _POLY64) -> int:
    res = 0
    for i in range(64):
        if (p >> i) & 1:
            res ^= _mulxpow64(v, i, c)
    return res & _MASK64


def snow3g_uia2(ik: bytes, count: int, fresh: int, direction: int, msg: bytes, bit_length: Optional[int] = None) -> bytes:
    """Compute 32-bit 3GPP TS 35.215 UIA2 (f9 / 128-EIA1) MAC-I."""
    if len(ik) != 16:
        raise ValueError("128-UIA2 requires a 16-byte IK")
    length = len(msg) * 8 if bit_length is None else int(bit_length)
    d = direction & 1
    iv3 = count & 0xFFFFFFFF
    iv2 = fresh & 0xFFFFFFFF
    iv1 = (count ^ (d << 31)) & 0xFFFFFFFF
    iv0 = (fresh ^ (d << 15)) & 0xFFFFFFFF
    iv = struct.pack(">4I", iv3, iv2, iv1, iv0)

    z = Snow3GCipher(ik, iv).keystream_words(5)
    p = ((z[0] << 32) | z[1]) & _MASK64
    q = ((z[2] << 32) | z[3]) & _MASK64
    otp = z[4] & 0xFFFFFFFF

    # Truncate message to exact bit_length bits and zero-pad to multiple of 64 bits
    n_bytes = (length + 7) // 8
    buf = bytearray(msg[:n_bytes])
    if len(buf) < n_bytes:
        buf.extend(bytes(n_bytes - len(buf)))
    rem_bits = length % 8
    if rem_bits != 0 and buf:
        mask = (0xFF << (8 - rem_bits)) & 0xFF
        buf[-1] &= mask
    while len(buf) % 8 != 0:
        buf.append(0)
    if not buf:
        buf.extend(bytes(8))

    eval_acc = 0
    for off in range(0, len(buf), 8):
        m_i = int.from_bytes(buf[off : off + 8], "big")
        eval_acc = _mul64(eval_acc ^ m_i, p)
    eval_acc ^= length & _MASK64
    eval_acc = _mul64(eval_acc, q)
    mac_i = ((eval_acc >> 32) ^ otp) & 0xFFFFFFFF
    return struct.pack(">I", mac_i)


class Snow3gUia2Mac:
    """KAT-compatible wrapper for 3GPP 128-UIA2 (nonce encodes 11B count||fresh||dir||bitlen_be16 or empty)."""

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._nonce = nonce
        self._variant = variant or "128-UIA2"

    def _params(self, data: bytes) -> tuple[int, int, int, int]:
        if len(self._nonce) >= 11:
            count = int.from_bytes(self._nonce[0:4], "big")
            fresh = int.from_bytes(self._nonce[4:8], "big")
            direction = self._nonce[8] & 1
            bitlen = int.from_bytes(self._nonce[9:11], "big")
            return count, fresh, direction, (bitlen if bitlen > 0 else len(data) * 8)
        return 0, 0, 0, len(data) * 8

    def encrypt_bytes(self, data: bytes) -> bytes:
        count, fresh, direction, bitlen = self._params(data)
        return snow3g_uia2(self._key, count, fresh, direction, data, bit_length=bitlen)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def digest(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.encrypt_hex(data_hex)
