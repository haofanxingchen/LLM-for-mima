"""NIST FIPS 202 SHA3-512 (Keccak-f[1600], r=576, c=1024, domain byte 0x06)."""
from __future__ import annotations

import hashlib
from typing import Optional


class Sha3_512Hash:
    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._variant = variant or "SHA3-512"

    def digest(self, data: bytes) -> bytes:
        return hashlib.sha3_512(data).digest()

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
