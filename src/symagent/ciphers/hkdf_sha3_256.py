"""IETF RFC 5869 + NIST FIPS 202 HKDF-SHA3-256 (32-byte Keccak Extract PRK & Expand OKM)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hkdf_sha3_256(ikm: bytes, salt: bytes = b"", info: bytes = b"", length: int = 32) -> bytes:
    if not salt:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha3_256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha3_256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


class HkdfSha3_256Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._salt = nonce
        self._variant = variant or "HKDF-SHA3-256"

    def digest(self, data: bytes) -> bytes:
        return hkdf_sha3_256(self._key, salt=self._salt, info=data, length=32)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
