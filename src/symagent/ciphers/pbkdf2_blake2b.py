"""RFC 8018 PBKDF2-HMAC-BLAKE2b Password-Based Key Derivation Function."""
from __future__ import annotations

import hashlib
from typing import Optional


def pbkdf2_blake2b(password: bytes, salt: bytes, iterations: int = 1000, dklen: int = 64) -> bytes:
    return hashlib.pbkdf2_hmac("blake2b", password, salt, iterations, dklen=dklen)


class Pbkdf2Blake2bCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.password = bytes(key)
        self.salt = bytes(nonce)
        self.iterations = counter if counter > 0 else 1000
        self.variant = variant or "PBKDF2-HMAC-BLAKE2b"

    def derive(self, dklen: int = 64) -> bytes:
        return pbkdf2_blake2b(self.password, self.salt, self.iterations, dklen)

    def digest_hex(self, salt_override_hex: str) -> str:
        s = bytes.fromhex(salt_override_hex) if salt_override_hex else self.salt
        return pbkdf2_blake2b(self.password, s, self.iterations, 64).hex()

    def encrypt_hex(self, salt_override_hex: str) -> str:
        return self.digest_hex(salt_override_hex)
