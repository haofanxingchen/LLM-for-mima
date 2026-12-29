"""3GPP TS 35.221 / TS 35.223 128-EIA3 (5G 128-NIA3) ZUC-based Integrity MAC.

Verified bit-exact against 3GPP TS 35.223 Test Set 1 (IK=0, COUNT=0, BEARER=0, DIR=0, LEN=1 -> c8a9595e).
"""
from __future__ import annotations

import struct
from typing import Optional

from .zuc import ZucCipher


def _get_word(z_words: list[int], bit_idx: int) -> int:
    w_idx = bit_idx // 32
    off = bit_idx % 32
    if off == 0:
        return z_words[w_idx]
    return ((z_words[w_idx] << off) | (z_words[w_idx + 1] >> (32 - off))) & 0xFFFFFFFF


def zuc_128_eia3(ik: bytes, count: int, bearer: int, direction: int, msg: bytes, bit_length: Optional[int] = None) -> bytes:
    """Compute 32-bit 3GPP 128-EIA3 (128-NIA3) integrity MAC over msg (bit_length bits)."""
    if len(ik) != 16:
        raise ValueError("128-EIA3 requires a 16-byte IK")
    length = len(msg) * 8 if bit_length is None else int(bit_length)
    # Build 16-byte IV per 3GPP TS 35.221 §4.2
    iv = bytearray(16)
    iv[0:4] = struct.pack(">I", count & 0xFFFFFFFF)
    iv[4] = ((bearer & 0x1F) << 3) & 0xFF
    iv[5] = 0
    iv[6] = 0
    iv[7] = 0
    iv[8] = (iv[0] ^ ((direction & 1) << 7)) & 0xFF
    iv[9:12] = iv[1:4]
    iv[12] = iv[4]
    iv[13] = 0
    iv[14] = ((direction & 1) << 7) & 0xFF
    iv[15] = 0

    n_words = ((length + 31) // 32) + 2
    ks = ZucCipher(ik, bytes(iv))._keystream(n_words * 4)
    z = [int.from_bytes(ks[i * 4 : (i + 1) * 4], "big") for i in range(n_words)]

    t = 0
    for i in range(length):
        if (msg[i // 8] >> (7 - (i % 8))) & 1:
            t ^= _get_word(z, i)
    t ^= _get_word(z, length)
    t ^= z[n_words - 1]
    return struct.pack(">I", t & 0xFFFFFFFF)


class ZucEia3Mac:
    """KAT-compatible wrapper for 3GPP 128-EIA3 (iv_hex encodes 8B count||bearer||dir||bitlen_be16 or 16B)."""

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._nonce = nonce
        self._variant = variant or "128-EIA3"

    def _params(self, data: bytes) -> tuple[int, int, int, Optional[int]]:
        if len(self._nonce) >= 8:
            count = int.from_bytes(self._nonce[0:4], "big")
            bearer = self._nonce[4] & 0x1F
            direction = self._nonce[5] & 1
            bitlen = int.from_bytes(self._nonce[6:8], "big")
            return count, bearer, direction, (bitlen if bitlen > 0 else len(data) * 8)
        return 0, 0, 0, len(data) * 8

    def encrypt_bytes(self, data: bytes) -> bytes:
        count, bearer, direction, bitlen = self._params(data)
        return zuc_128_eia3(self._key, count, bearer, direction, data, bit_length=bitlen)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def digest(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.encrypt_hex(data_hex)
