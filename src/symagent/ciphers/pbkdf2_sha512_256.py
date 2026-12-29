"""RFC 8018 / NIST SP 800-132 PBKDF2-HMAC-SHA-512/256."""
from __future__ import annotations

import hashlib
from typing import Optional


def pbkdf2_sha512_256(password: bytes, salt: bytes, iterations: int = 1000, dklen: int = 32) -> bytes:
    return hashlib.pbkdf2_hmac("sha512_256", password, salt, iterations, dklen=dklen)


class Pbkdf2Sha512_256Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.password = bytes(key)
        self.salt = bytes(nonce)
        self.iterations = int(counter) if counter and int(counter) > 0 else 1000
        self.variant = variant or "PBKDF2-HMAC-SHA-512/256"

    def derive(self, salt: bytes, iterations: int = 1000, dklen: int = 32) -> bytes:
        return pbkdf2_sha512_256(self.password, salt, iterations, dklen)

    def digest_hex(self, salt_hex: str) -> str:
        salt = bytes.fromhex(salt_hex) if salt_hex else self.salt
        return pbkdf2_sha512_256(self.password, salt, self.iterations, 32).hex()

    def encrypt_hex(self, salt_hex: str) -> str:
        return self.digest_hex(salt_hex)
