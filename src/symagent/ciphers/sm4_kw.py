"""RFC 3394 / NIST SP 800-38F Authenticated Key Wrap Instantiated with GM/T SM4."""
from __future__ import annotations

import struct
from typing import Optional
from .sm4 import Sm4Cipher

DEFAULT_IV = b"\xa6" * 8


def sm4_key_wrap(kek: bytes, key_data: bytes, iv: bytes = DEFAULT_IV) -> bytes:
    if len(kek) != 16:
        raise ValueError("SM4-KW KEK must be 16 bytes")
    if len(key_data) < 16 or len(key_data) % 8 != 0:
        raise ValueError("SM4-KW key_data must be >= 16 bytes and multiple of 8 bytes")
    if len(iv) != 8:
        raise ValueError("SM4-KW IV must be 8 bytes")
    n = len(key_data) // 8
    r = [key_data[8 * i : 8 * (i + 1)] for i in range(n)]
    a = struct.unpack(">Q", iv)[0]
    sm4 = Sm4Cipher(kek)
    for j in range(6):
        for i in range(n):
            b = sm4.encrypt_block(struct.pack(">Q", a) + r[i])
            msb = struct.unpack(">Q", b[:8])[0]
            t = n * j + (i + 1)
            a = msb ^ t
            r[i] = b[8:]
    return struct.pack(">Q", a) + b"".join(r)


def sm4_key_unwrap(kek: bytes, wrapped: bytes, iv: bytes = DEFAULT_IV) -> bytes:
    if len(kek) != 16:
        raise ValueError("SM4-KW KEK must be 16 bytes")
    if len(wrapped) < 24 or len(wrapped) % 8 != 0:
        raise ValueError("SM4-KW wrapped data must be >= 24 bytes and multiple of 8 bytes")
    n = len(wrapped) // 8 - 1
    a = struct.unpack(">Q", wrapped[:8])[0]
    r = [wrapped[8 * (i + 1) : 8 * (i + 2)] for i in range(n)]
    sm4 = Sm4Cipher(kek)
    for j in range(5, -1, -1):
        for i in range(n - 1, -1, -1):
            t = n * j + (i + 1)
            b = sm4.decrypt_block(struct.pack(">Q", a ^ t) + r[i])
            a = struct.unpack(">Q", b[:8])[0]
            r[i] = b[8:]
    if struct.pack(">Q", a) != iv:
        raise ValueError("SM4-KW unwrap integrity check failed (AIV mismatch)")
    return b"".join(r)


class Sm4KwCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 8 else DEFAULT_IV
        self.variant = variant or "SM4-128-KW"

    def encrypt_block(self, block: bytes) -> bytes:
        return sm4_key_wrap(self.key, block, self.iv)

    def decrypt_block(self, block: bytes) -> bytes:
        return sm4_key_unwrap(self.key, block, self.iv)

    def encrypt_hex(self, pt_hex: str) -> str:
        return sm4_key_wrap(self.key, bytes.fromhex(pt_hex), self.iv).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return sm4_key_unwrap(self.key, bytes.fromhex(ct_hex), self.iv).hex()
