"""AES Key Wrap (IETF RFC 3394 / NIST SP 800-38F KW).

Deterministic 6-round authenticated key-wrapping algorithm using AES-128/192/256
and default Initial Value AIV = 0xA6A6A6A6A6A6A6A6 for wrapping multiples of
64-bit key data blocks.
"""

from __future__ import annotations

import struct

from Crypto.Cipher import AES

from .base import BlockCipher

DEFAULT_IV = b"\xa6" * 8


def aes_key_wrap(kek: bytes, key_data: bytes, iv: bytes = DEFAULT_IV) -> bytes:
    """RFC 3394 Section 2.2.1 AES Key Wrap."""
    if len(kek) not in (16, 24, 32):
        raise ValueError("KEK must be 16, 24, or 32 bytes")
    if len(key_data) < 16 or len(key_data) % 8 != 0:
        raise ValueError("Key data must be at least 16 bytes and a multiple of 8 bytes")
    if len(iv) != 8:
        raise ValueError("IV must be 8 bytes")
    n = len(key_data) // 8
    r = [key_data[8 * i : 8 * (i + 1)] for i in range(n)]
    a = struct.unpack(">Q", iv)[0]
    aes = AES.new(kek, AES.MODE_ECB)

    for j in range(6):
        for i in range(n):
            b = aes.encrypt(struct.pack(">Q", a) + r[i])
            msb = struct.unpack(">Q", b[:8])[0]
            t = n * j + (i + 1)
            a = msb ^ t
            r[i] = b[8:]
    return struct.pack(">Q", a) + b"".join(r)


def aes_key_unwrap(kek: bytes, wrapped: bytes, iv: bytes = DEFAULT_IV) -> bytes:
    """RFC 3394 Section 2.2.2 AES Key Unwrap with strict integrity verification."""
    if len(kek) not in (16, 24, 32):
        raise ValueError("KEK must be 16, 24, or 32 bytes")
    if len(wrapped) < 24 or len(wrapped) % 8 != 0:
        raise ValueError("Wrapped data must be at least 24 bytes and a multiple of 8 bytes")
    n = len(wrapped) // 8 - 1
    a = struct.unpack(">Q", wrapped[:8])[0]
    r = [wrapped[8 * (i + 1) : 8 * (i + 2)] for i in range(n)]
    aes = AES.new(kek, AES.MODE_ECB)

    for j in range(5, -1, -1):
        for i in range(n - 1, -1, -1):
            t = n * j + (i + 1)
            b = aes.decrypt(struct.pack(">Q", a ^ t) + r[i])
            a = struct.unpack(">Q", b[:8])[0]
            r[i] = b[8:]
    if struct.pack(">Q", a) != iv:
        raise ValueError("AES Key Unwrap integrity check failed (A != IV)")
    return b"".join(r)


class AesKwCipher(BlockCipher):
    block_bytes = 16

    def __init__(self, key: bytes):
        self.key = key
        self.key_bytes = len(key)

    def encrypt_block(self, block: bytes) -> bytes:
        return aes_key_wrap(self.key, block)

    def decrypt_block(self, block: bytes) -> bytes:
        return aes_key_unwrap(self.key, block)
