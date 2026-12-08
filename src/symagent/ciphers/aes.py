"""AES adapter backed by PyCryptodome (reference implementation)."""

from __future__ import annotations

from Crypto.Cipher import AES

from .base import BlockCipher


class AesCipher(BlockCipher):
    block_bytes = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24 or 32 bytes")
        self.key_bytes = len(key)
        self.key = key

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        return AES.new(self.key, AES.MODE_ECB).encrypt(block)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        return AES.new(self.key, AES.MODE_ECB).decrypt(block)
