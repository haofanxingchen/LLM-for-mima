"""NIST FIPS 198-1 + FIPS 202 HMAC-SHA3-384 (104-byte Keccak sponge rate block)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hmac_sha3_384(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha3_384).digest()


class HmacSha3_384Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._variant = variant or "HMAC-SHA3-384"

    def digest(self, data: bytes) -> bytes:
        return hmac_sha3_384(self._key, data)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
