"""HKDF-SHA-1 Extract-and-Expand KDF (IETF RFC 5869 Appendix A.4-A.6).

Two-stage HMAC-SHA-1 key derivation function (20-byte PRK, 64-byte HMAC block),
included for historical RFC 5869 reference and security comparison against
HKDF-SHA-256/384/512 and HKDF-SM3.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hkdf_extract_sha1(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 20
    return hmac.new(salt, ikm, hashlib.sha1).digest()


def hkdf_expand_sha1(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 20:
        raise ValueError("HKDF-SHA-1 output length must be in 0..5100 bytes")
    n = (length + 19) // 20
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha1).digest()
        okm.extend(t)
    return bytes(okm[:length])


def hkdf_sha1(ikm: bytes, salt: bytes = b"", info: bytes = b"", length: int = 42) -> bytes:
    return hkdf_expand_sha1(hkdf_extract_sha1(salt, ikm), info, length)


class HkdfSha1Cipher:
    name = "HKDF-SHA-1"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.salt = bytes(nonce)
        self.variant = variant or "HKDF-SHA-1"
        self.okm_len = int(counter) if counter > 0 else 42

    def digest(self, info: bytes) -> bytes:
        return hkdf_sha1(self.key, salt=self.salt, info=info, length=self.okm_len)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
