"""IETF RFC 8018 / NIST SP 800-132 PBKDF2-HMAC-SHA-384 (48-byte PRF, 128-byte HMAC block)."""
from __future__ import annotations

import hashlib
from typing import Optional


def pbkdf2_sha384(password: bytes, salt: bytes, iterations: int = 1000, dklen: int = 48) -> bytes:
    return hashlib.pbkdf2_hmac("sha384", password, salt, iterations, dklen=dklen)


class Pbkdf2Sha384Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._password = key
        self._salt = nonce
        self._iterations = counter if counter > 0 else 1000
        self._variant = variant or "PBKDF2-HMAC-SHA384"

    def encrypt_bytes(self, data: bytes) -> bytes:
        salt = self._salt if self._salt else data
        return pbkdf2_sha384(self._password, salt, iterations=self._iterations, dklen=48)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def digest(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.encrypt_hex(data_hex)
