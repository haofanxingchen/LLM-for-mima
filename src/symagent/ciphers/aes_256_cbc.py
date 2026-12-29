"""NIST SP 800-38A §F.2.5 Post-Quantum-Ready AES-256-CBC Mode."""
from __future__ import annotations

from typing import Optional

from Crypto.Cipher import AES


def aes_256_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(key) != 32 or len(iv) != 16 or len(data) % 16 != 0:
        raise ValueError("AES-256-CBC requires 32-byte key, 16-byte IV, and block-aligned data")
    return AES.new(key, AES.MODE_CBC, iv=iv).encrypt(data)


def aes_256_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(key) != 32 or len(iv) != 16 or len(data) % 16 != 0:
        raise ValueError("AES-256-CBC requires 32-byte key, 16-byte IV, and block-aligned data")
    return AES.new(key, AES.MODE_CBC, iv=iv).decrypt(data)


class Aes256CbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "AES-256-CBC"

    def encrypt_hex(self, pt_hex: str) -> str:
        return aes_256_cbc_encrypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return aes_256_cbc_decrypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
