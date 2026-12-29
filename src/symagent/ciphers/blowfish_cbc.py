"""Schneier (1993) Blowfish-CBC (64-Bit Feistel CBC Mode — Sweet32 2^32 Block Bound)."""
from __future__ import annotations

from typing import Optional

from Crypto.Cipher import Blowfish


def blowfish_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    return Blowfish.new(key, Blowfish.MODE_CBC, iv=iv).encrypt(plaintext)


def blowfish_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    return Blowfish.new(key, Blowfish.MODE_CBC, iv=iv).decrypt(ciphertext)


class BlowfishCbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 8 else bytes(8)
        self._variant = variant or "Blowfish-CBC"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return blowfish_cbc_encrypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return blowfish_cbc_decrypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
