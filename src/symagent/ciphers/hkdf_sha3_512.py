"""IETF RFC 5869 / NIST SP 800-56C Rev. 2 HKDF-SHA3-512 (72-byte rate block)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hkdf_sha3_512(ikm: bytes, *, salt: bytes = b"", info: bytes = b"", length: int = 64) -> bytes:
    actual_salt = salt if salt else bytes(64)
    prk = hmac.new(actual_salt, ikm, hashlib.sha3_512).digest()
    okm = bytearray()
    t = b""
    idx = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([idx]), hashlib.sha3_512).digest()
        okm.extend(t)
        idx += 1
    return bytes(okm[:length])


class HkdfSha3_512Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.ikm = bytes(key)
        self.salt = bytes(nonce)
        self.variant = variant or "HKDF-SHA3-512"

    def digest(self, data: bytes) -> bytes:
        return hkdf_sha3_512(self.ikm, salt=self.salt, info=data, length=64)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
