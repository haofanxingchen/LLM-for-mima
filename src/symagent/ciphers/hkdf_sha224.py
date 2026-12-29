"""IETF RFC 5869 HKDF-SHA-224 (28-byte Extract PRK & Expand OKM)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hkdf_sha224(ikm: bytes, salt: bytes = b"", info: bytes = b"", length: int = 28) -> bytes:
    hash_len = 28
    if not salt:
        salt = bytes(hash_len)
    prk = hmac.new(salt, ikm, hashlib.sha224).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha224).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


class HkdfSha224Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._salt = nonce
        self._variant = variant or "HKDF-SHA-224"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return hkdf_sha224(self._key, salt=self._salt, info=data, length=32)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def digest(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.encrypt_hex(data_hex)
