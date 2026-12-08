from __future__ import annotations

from abc import ABC, abstractmethod


class BlockCipher(ABC):
    """Minimal interface used by the verification and analysis layers."""

    block_bytes: int
    key_bytes: int

    @abstractmethod
    def encrypt_block(self, block: bytes) -> bytes:
        raise NotImplementedError

    @abstractmethod
    def decrypt_block(self, block: bytes) -> bytes:
        raise NotImplementedError

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ciphertext_hex)).hex()
