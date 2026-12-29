"""XXTEA (Corrected Block TEA / BTEA — Wheeler & Needham 1998).

Variable-length n-word (n >= 2, 32-bit little-endian words) unbalanced Feistel ARX block cipher
using q = 6 + floor(52 / n) full cycles. Broken by Yarrkov (ePrint 2010/254) for n >= 53 words
(where q collapses to 6 cycles) in 2^59 chosen-plaintext queries.
"""
from __future__ import annotations

import struct
from typing import Optional

_DELTA = 0x9E3779B9
_MASK32 = 0xFFFFFFFF


def _mx(z: int, y: int, s: int, k: list[int], p: int, e: int) -> int:
    return ((((z >> 5) ^ ((y << 2) & _MASK32)) + (((y >> 3) ^ ((z << 4) & _MASK32)))) ^ ((s ^ y) + (k[(p & 3) ^ e] ^ z))) & _MASK32


def xxtea_encrypt(key: bytes, data: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("XXTEA requires a 16-byte key")
    if len(data) < 8 or len(data) % 4 != 0:
        raise ValueError("XXTEA data length must be >= 8 bytes and multiple of 4")
    k = list(struct.unpack("<4I", key))
    v = list(struct.unpack(f"<{len(data)//4}I", data))
    n = len(v)
    q = 6 + 52 // n
    s = 0
    z = v[n - 1]
    for _ in range(q):
        s = (s + _DELTA) & _MASK32
        e = (s >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _mx(z, y, s, k, p, e)) & _MASK32
            z = v[p]
        y = v[0]
        v[n - 1] = (v[n - 1] + _mx(z, y, s, k, n - 1, e)) & _MASK32
        z = v[n - 1]
    return struct.pack(f"<{n}I", *v)


def xxtea_decrypt(key: bytes, data: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("XXTEA requires a 16-byte key")
    if len(data) < 8 or len(data) % 4 != 0:
        raise ValueError("XXTEA data length must be >= 8 bytes and multiple of 4")
    k = list(struct.unpack("<4I", key))
    v = list(struct.unpack(f"<{len(data)//4}I", data))
    n = len(v)
    q = 6 + 52 // n
    s = (q * _DELTA) & _MASK32
    y = v[0]
    for _ in range(q):
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(z, y, s, k, p, e)) & _MASK32
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(z, y, s, k, 0, e)) & _MASK32
        y = v[0]
        s = (s - _DELTA) & _MASK32
    return struct.pack(f"<{n}I", *v)


class XxteaCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._variant = variant or "XXTEA-128"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return xxtea_encrypt(self._key, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return xxtea_decrypt(self._key, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
