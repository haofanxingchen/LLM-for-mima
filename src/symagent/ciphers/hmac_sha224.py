"""HMAC-SHA-224 Keyed-Hash Message Authentication Code (IETF RFC 4231 / FIPS 198-1).

Double-pass nested keyed hash over NIST FIPS 180-4 SHA-224 (64-byte block,
28-byte / 224-bit authentication tag). Cross-verified against RFC 4231 TC1/TC2/TC3.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hmac_sha224(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha224).digest()


class HmacSha224Cipher:
    name = "HMAC-SHA-224"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.variant = variant or "HMAC-SHA-224"

    def digest(self, msg: bytes) -> bytes:
        return hmac_sha224(self.key, msg)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
