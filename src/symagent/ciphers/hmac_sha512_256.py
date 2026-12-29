"""RFC 2104 / FIPS 180-4 HMAC-SHA-512/256 (Length-Extension-Immune Truncated SHA-2)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hmac_sha512_256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, lambda d=b"": hashlib.new("sha512_256", d)).digest()


class HmacSha512_256Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.variant = variant or "HMAC-SHA-512/256"

    def mac(self, message: bytes) -> bytes:
        return hmac_sha512_256(self.key, message)

    def digest_hex(self, msg_hex: str) -> str:
        return self.mac(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
