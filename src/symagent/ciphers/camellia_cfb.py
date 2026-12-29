"""ISO/IEC 10116 / NTT Camellia-128-CFB128 (128-bit Cipher Feedback Mode)."""
from __future__ import annotations

from typing import Optional

from .camellia import CamelliaCipher


def camellia_cfb_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("Camellia-CFB requires a 16-byte IV")
    cam = CamelliaCipher(key)
    fb = iv
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        ks = cam.encrypt_block(fb)
        chunk = plaintext[i : i + 16]
        c = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(c)
        fb = c if len(c) == 16 else (fb[len(c) :] + c)
    return bytes(out)


def camellia_cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("Camellia-CFB requires a 16-byte IV")
    cam = CamelliaCipher(key)
    fb = iv
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        ks = cam.encrypt_block(fb)
        chunk = ciphertext[i : i + 16]
        p = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(p)
        fb = chunk if len(chunk) == 16 else (fb[len(chunk) :] + chunk)
    return bytes(out)


class CamelliaCfbCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 16 else bytes(16)
        self._variant = variant or "Camellia-128-CFB128"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return camellia_cfb_encrypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return camellia_cfb_decrypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
