"""NIST FIPS 198-1 + FIPS 202 HMAC-SHA3-512 (72-byte sponge rate block size)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hmac_sha3_512(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha3_512).digest()


class HmacSha3_512Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._variant = variant or "HMAC-SHA3-512"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return hmac_sha3_512(self._key, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def digest(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.encrypt_hex(data_hex)
