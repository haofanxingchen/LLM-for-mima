"""NIST SP 800-38A §6.2 AES-192-CBC Block Cipher Mode."""
from __future__ import annotations

from typing import Optional
from Crypto.Cipher import AES


def aes_192_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(key) != 24 or len(iv) != 16 or len(plaintext) % 16 != 0:
        raise ValueError("AES-192-CBC requires 24B key, 16B IV, and block-aligned data")
    return AES.new(key, AES.MODE_CBC, iv=iv).encrypt(plaintext)


def aes_192_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(key) != 24 or len(iv) != 16 or len(ciphertext) % 16 != 0:
        raise ValueError("AES-192-CBC requires 24B key, 16B IV, and block-aligned data")
    return AES.new(key, AES.MODE_CBC, iv=iv).decrypt(ciphertext)


class Aes192CbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "AES-192-CBC"

    def encrypt_hex(self, pt_hex: str) -> str:
        return aes_192_cbc_encrypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return aes_192_cbc_decrypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
