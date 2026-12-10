"""Camellia adapter backed by the `cryptography` reference implementation."""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .base import BlockCipher


class CamelliaCipher(BlockCipher):
    block_bytes = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("Camellia key must be 16, 24 or 32 bytes")
        self.key = key
        self.key_bytes = len(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("Camellia block must be 16 bytes")
        encryptor = Cipher(algorithms.Camellia(self.key), modes.ECB()).encryptor()
        return encryptor.update(block) + encryptor.finalize()

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("Camellia block must be 16 bytes")
        decryptor = Cipher(algorithms.Camellia(self.key), modes.ECB()).decryptor()
        return decryptor.update(block) + decryptor.finalize()
