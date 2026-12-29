"""NIST FIPS PUB 180-4 SHA-224 Cryptographic Hash Function (RFC 3874).

64-round 32-bit SHA-256 compression core initialized with distinct fractional
square-root IVs (second 32 bits of sqrt(23..53)) and truncated to 224 bits,
preventing trivial length-extension attacks via 32-bit hidden capacity.
"""

from __future__ import annotations

import hashlib
from typing import Optional


class Sha224Hash:
    name = "SHA-224"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.variant = variant or "SHA-224"

    def digest(self, data: bytes) -> bytes:
        return hashlib.sha224(data).digest()

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
