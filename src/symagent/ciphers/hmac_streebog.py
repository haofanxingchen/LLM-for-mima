"""IETF RFC 7836 / GOST R 34.11-2012 HMAC-Streebog-256 & HMAC-Streebog-512.

RFC 2104 Keyed-Hash MAC instantiated over 64-byte block Streebog (GOST R 34.11-2012).
"""
from __future__ import annotations

from typing import Optional

from .streebog import streebog_digest


def hmac_streebog(key: bytes, msg: bytes, digest_bits: int = 256) -> bytes:
    b_len = 64
    k = streebog_digest(key, digest_bits) if len(key) > b_len else key
    k = k + bytes(b_len - len(k))
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return streebog_digest(opad + streebog_digest(ipad + msg, digest_bits), digest_bits)


class HmacStreebogCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.variant = variant or "HMAC-Streebog-256"
        self.digest_bits = 512 if "512" in self.variant else 256

    def digest(self, data: bytes) -> bytes:
        return hmac_streebog(self.key, data, self.digest_bits)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
