"""ARIA-GCM (RFC 6209 / KS X 1213 + NIST SP 800-38D) AEAD.

Pure-Python Galois/Counter Mode instantiated with SymAgent's verified
ARIA-128/192/256 involutive SPN block cipher and bit-reflected GF(2^128) GHASH.
"""

from __future__ import annotations

from typing import Tuple

from .aria import AriaCipher
from .camellia_gcm import _gcm_decrypt_with_cipher, _gcm_encrypt_with_cipher


def aria_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    return _gcm_encrypt_with_cipher(AriaCipher(key), iv, plaintext, aad)


def aria_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    return _gcm_decrypt_with_cipher(AriaCipher(key), iv, ciphertext, tag, aad)


class AriaGcmCipher:
    name = "ARIA-GCM"

    def __init__(self, key: bytes, *, variant: str = "ARIA-128-GCM", iv: bytes | None = None, aad: bytes = b""):
        if len(key) not in (16, 24, 32):
            raise ValueError("ARIA-GCM requires 128/192/256-bit key")
        self.key = bytes(key)
        self.variant = variant
        self.iv = bytes(iv) if iv is not None else bytes(12)
        self.aad = bytes(aad)

    def encrypt_block(self, pt: bytes) -> bytes:
        ct, tag = aria_gcm_encrypt(self.key, self.iv, pt, self.aad)
        return ct + tag

    def decrypt_block(self, ct_tag: bytes) -> bytes:
        if len(ct_tag) < 16:
            raise ValueError("ciphertext+tag must be at least 16 bytes")
        return aria_gcm_decrypt(self.key, self.iv, ct_tag[:-16], ct_tag[-16:], self.aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
