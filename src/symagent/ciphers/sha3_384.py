"""NIST FIPS 202 SHA3-384 (Keccak-f[1600], r=832, c=768, domain byte 0x06)."""
from __future__ import annotations

import hashlib
from typing import Optional


class Sha3_384Hash:
    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._variant = variant or "SHA3-384"

    def digest(self, data: bytes) -> bytes:
        return hashlib.sha3_384(data).digest()

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
