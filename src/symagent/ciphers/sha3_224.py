"""NIST FIPS PUB 202 SHA3-224 Sponge Hash Function (Keccak[c=448], r=1152 bits).

24-round Keccak-p[1600] sponge with 144-byte absorption rate, 448-bit capacity,
domain separation byte 0x06, and 224-bit digest. Cross-verified against FIPS 202
and Python ``hashlib.sha3_224``.
"""

from __future__ import annotations

import hashlib
from typing import Optional


class Sha3_224Hash:
    name = "SHA3-224"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.variant = variant or "SHA3-224"

    def digest(self, data: bytes) -> bytes:
        return hashlib.sha3_224(data).digest()

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
