"""Blowfish 64-bit Feistel block cipher (Bruce Schneier, FSE 1993).

16-round Feistel network with variable 32..448-bit key and key-dependent
P-array (18 x 32-bit) and 4 S-boxes (256 x 32-bit each), backed by PyCryptodome.
"""
from __future__ import annotations

from Crypto.Cipher import Blowfish

from .base import BlockCipher


class BlowfishCipher(BlockCipher):
    """Blowfish 64-bit block cipher (32..448-bit key, 16 Feistel rounds)."""

    block_bytes = 8

    def __init__(self, key: bytes):
        if not (4 <= len(key) <= 56):
            raise ValueError("Blowfish key must be 4..56 bytes (32..448 bits)")
        self.key = key
        self.key_bytes = len(key)
        self._cipher = Blowfish.new(key, Blowfish.MODE_ECB)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Blowfish block must be 8 bytes")
        return self._cipher.encrypt(block)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Blowfish block must be 8 bytes")
        return self._cipher.decrypt(block)
