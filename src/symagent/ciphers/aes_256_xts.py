"""IEEE P1619 / NIST SP 800-38E XTS-AES-256 (512-bit Dual-Key) Disk Storage Mode."""
from __future__ import annotations

from typing import Optional
from .aes_xts import aes_xts_decrypt, aes_xts_encrypt


def aes_256_xts_encrypt(key64: bytes, tweak16: bytes, plaintext: bytes) -> bytes:
    if len(key64) != 64:
        raise ValueError("AES-256-XTS requires a 64-byte (512-bit) dual key K1||K2")
    return aes_xts_encrypt(key64, tweak16, plaintext)


def aes_256_xts_decrypt(key64: bytes, tweak16: bytes, ciphertext: bytes) -> bytes:
    if len(key64) != 64:
        raise ValueError("AES-256-XTS requires a 64-byte (512-bit) dual key K1||K2")
    return aes_xts_decrypt(key64, tweak16, ciphertext)


class Aes256XtsCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.tweak = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "XTS-AES-256"

    def encrypt_hex(self, pt_hex: str) -> str:
        return aes_256_xts_encrypt(self.key, self.tweak, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return aes_256_xts_decrypt(self.key, self.tweak, bytes.fromhex(ct_hex)).hex()
