"""RFC 8018 PBKDF2-HMAC-BLAKE2s Password-Based Key Derivation Function."""
from __future__ import annotations

import hashlib
from typing import Optional


def pbkdf2_blake2s(password: bytes, salt: bytes, iterations: int = 1000, dklen: int = 32) -> bytes:
    return hashlib.pbkdf2_hmac("blake2s", password, salt, iterations, dklen=dklen)


class Pbkdf2Blake2sCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.password = bytes(key)
        self.salt = bytes(nonce)
        self.iterations = counter if counter > 0 else 1000
        self.variant = variant or "PBKDF2-HMAC-BLAKE2s"

    def derive(self, dklen: int = 32) -> bytes:
        return pbkdf2_blake2s(self.password, self.salt, self.iterations, dklen)

    def digest_hex(self, salt_override_hex: str) -> str:
        s = bytes.fromhex(salt_override_hex) if salt_override_hex else self.salt
        return pbkdf2_blake2s(self.password, s, self.iterations, 32).hex()

    def encrypt_hex(self, salt_override_hex: str) -> str:
        return self.digest_hex(salt_override_hex)
