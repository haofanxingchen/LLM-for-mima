"""RFC 2104 + RFC 7693 HMAC-BLAKE2s-256 (64-Byte Block ARX Nested MAC)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hmac_blake2s(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.blake2s).digest()


class HmacBlake2sCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.variant = variant or "HMAC-BLAKE2s"

    def digest(self, data: bytes) -> bytes:
        return hmac_blake2s(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
