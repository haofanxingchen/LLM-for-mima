"""Anderson-Biham-Knudsen (1998) Serpent-128-CBC (AES Finalist 32-Round Bitsliced CBC Mode)."""
from __future__ import annotations

from typing import Optional

from .serpent import SerpentCipher


def serpent_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16 or len(plaintext) % 16 != 0:
        raise ValueError("Serpent-CBC requires 16-byte IV and block-aligned plaintext")
    sp = SerpentCipher(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        prev = sp.encrypt_block(bytes(a ^ b for a, b in zip(plaintext[i : i + 16], prev)))
        out.extend(prev)
    return bytes(out)


def serpent_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16 or len(ciphertext) % 16 != 0:
        raise ValueError("Serpent-CBC requires 16-byte IV and block-aligned ciphertext")
    sp = SerpentCipher(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        c = ciphertext[i : i + 16]
        out.extend(bytes(a ^ b for a, b in zip(sp.decrypt_block(c), prev)))
        prev = c
    return bytes(out)


class SerpentCbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 16 else bytes(16)
        self._variant = variant or "Serpent-128-CBC"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return serpent_cbc_encrypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return serpent_cbc_decrypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
