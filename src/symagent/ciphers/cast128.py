"""CAST-128 / CAST5 (IETF RFC 2144 / ISO 18033-3) block cipher reference implementation.

Backed by PyCryptodome's exact RFC 2144 CAST engine supporting 40..128-bit keys
(12 rounds for keys <= 80 bits, 16 rounds for > 80 bits) with 64-bit blocks.
"""
from __future__ import annotations

from typing import Optional

from Crypto.Cipher import CAST


class Cast128Cipher:
    """CAST-128 (CAST5, RFC 2144) 64-bit Feistel block cipher."""

    block_bytes = 8

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if not (5 <= len(key) <= 16):
            raise ValueError("CAST-128 key must be between 5 and 16 bytes (40..128 bits)")
        self.key = key
        self.variant = variant or (f"CAST-128" if len(key) == 16 else f"CAST-{len(key) * 8}")
        self._cipher = CAST.new(key, CAST.MODE_ECB)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("CAST-128 block must be 8 bytes")
        return self._cipher.encrypt(block)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("CAST-128 block must be 8 bytes")
        return self._cipher.decrypt(block)

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
