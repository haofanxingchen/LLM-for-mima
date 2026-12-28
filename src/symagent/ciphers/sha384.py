"""NIST FIPS PUB 180-4 SHA-384 Hash Function (CNSA 2.0 / TLS 1.3 SHA-384).

Truncated 384-bit digest over 80-round 64-bit SHA-512 compression with distinct
FIPS 180-4 fractional square-root initial state (primes 23..53), naturally
immune to classical Merkle-Damgård length-extension attacks!
"""

from __future__ import annotations

import hashlib
from typing import Optional


class Sha384Hash:
    name = "SHA-384"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.variant = variant or "SHA-384"

    def digest(self, data: bytes) -> bytes:
        return hashlib.sha384(data).digest()

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
