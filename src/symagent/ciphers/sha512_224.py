"""NIST FIPS PUB 180-4 SHA-512/224 Cryptographic Hash Function (Section 5.3.6.1).

80-round 64-bit SHA-512 compression core initialized with domain-separated IVs
and truncated to 224 bits, offering high 64-bit throughput and full 288-bit
hidden capacity against length-extension attacks.
"""

from __future__ import annotations

import hashlib
from typing import Optional


class Sha512_224Hash:
    name = "SHA-512/224"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.variant = variant or "SHA-512/224"

    def digest(self, data: bytes) -> bytes:
        return hashlib.new("sha512_224", data).digest()

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
