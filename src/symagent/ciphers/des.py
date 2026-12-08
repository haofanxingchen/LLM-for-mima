"""DES adapter backed by PyCryptodome for test-vector verification."""

from __future__ import annotations

from Crypto.Cipher import DES

from .base import BlockCipher


class DesCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 8

    def __init__(self, key: bytes):
        if len(key) != 8:
            raise ValueError("DES key must be 8 bytes (56-bit effective key + parity)")
        self.key = key

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("DES block must be 8 bytes")
        return DES.new(self.key, DES.MODE_ECB).encrypt(block)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("DES block must be 8 bytes")
        return DES.new(self.key, DES.MODE_ECB).decrypt(block)
