"""IETF RFC 8018 / NIST SP 800-132 PBKDF2-HMAC-SHA-224 (28-byte PRF, 64-byte HMAC block)."""
from __future__ import annotations

import hashlib
from typing import Optional


def pbkdf2_sha224(password: bytes, salt: bytes, iterations: int = 1000, dklen: int = 28) -> bytes:
    return hashlib.pbkdf2_hmac("sha224", password, salt, iterations, dklen=dklen)


class Pbkdf2Sha224Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._password = key
        self._salt = nonce
        self._iterations = counter if counter > 0 else 1000
        self._variant = variant or "PBKDF2-HMAC-SHA224"

    def digest(self, data: bytes) -> bytes:
        salt = self._salt if self._salt else data
        return pbkdf2_sha224(self._password, salt, iterations=self._iterations, dklen=28)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
