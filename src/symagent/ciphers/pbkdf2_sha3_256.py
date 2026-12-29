"""NIST SP 800-132 / FIPS 202 PBKDF2-HMAC-SHA3-256 (136-byte rate block)."""
from __future__ import annotations

import hashlib
from typing import Optional


def pbkdf2_sha3_256(password: bytes, salt: bytes, iterations: int = 1000, dklen: int = 32) -> bytes:
    return hashlib.pbkdf2_hmac("sha3_256", password, salt, iterations, dklen=dklen)


class Pbkdf2Sha3_256Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._password = bytes(key)
        self._salt = bytes(nonce)
        self._iterations = counter if counter > 0 else 256
        self.variant = variant or "PBKDF2-HMAC-SHA3-256"

    def digest(self, data: bytes) -> bytes:
        salt = self._salt if self._salt else data
        return pbkdf2_sha3_256(self._password, salt, iterations=self._iterations, dklen=32)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
