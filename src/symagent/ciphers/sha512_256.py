"""NIST FIPS PUB 180-4 SHA-512/256 Hash Function.

64-bit-native 256-bit hash defined in FIPS 180-4 Section 5.3.6.2 (distinct IV
derived by XORing SHA-512 IV with 0xa5*8 and hashing 'SHA-512/256 IV Generation'),
faster than SHA-256 on 64-bit CPUs and naturally immune to length-extension attacks!
"""

from __future__ import annotations

import hashlib
from typing import Optional


class Sha512_256Hash:
    name = "SHA-512/256"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.variant = variant or "SHA-512/256"

    def digest(self, data: bytes) -> bytes:
        return hashlib.new("sha512_256", data).digest()

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
