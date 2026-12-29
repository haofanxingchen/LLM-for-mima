"""NIST SP 800-38B §D.3 AES-256-CMAC (OMAC1) Message Authentication Code."""
from __future__ import annotations

from typing import Optional
from .aes_cmac import aes_cmac


def aes_256_cmac(key: bytes, message: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256-CMAC requires a 32-byte key")
    return aes_cmac(key, message)


class Aes256CmacCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.variant = variant or "AES-256-CMAC"

    def mac(self, message: bytes) -> bytes:
        return aes_256_cmac(self.key, message)

    def digest_hex(self, msg_hex: str) -> str:
        return self.mac(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
