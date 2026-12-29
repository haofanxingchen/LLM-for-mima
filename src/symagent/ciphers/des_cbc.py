"""NIST FIPS 81 / SP 800-38A DES-CBC (Legacy 64-Bit Block CBC Mode)."""
from __future__ import annotations

from typing import Optional

from Crypto.Cipher import DES


def des_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    return DES.new(key, DES.MODE_CBC, iv=iv).encrypt(plaintext)


def des_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    return DES.new(key, DES.MODE_CBC, iv=iv).decrypt(ciphertext)


class DesCbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 8 else bytes(8)
        self._variant = variant or "DES-CBC"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return des_cbc_encrypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return des_cbc_decrypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
