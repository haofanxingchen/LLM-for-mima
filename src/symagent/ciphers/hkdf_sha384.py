"""HKDF-SHA-384 Extract-and-Expand KDF (IETF RFC 5869 / RFC 8446 TLS 1.3 SHA-384).

Two-stage key derivation function deployed in `TLS_AES_256_GCM_SHA384` and CNSA 2.0
high-security suites (48-byte PRK, 128-byte HMAC block size).
"""

from __future__ import annotations

import hashlib
import hmac


def hkdf_extract_sha384(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 48
    return hmac.new(salt, ikm, hashlib.sha384).digest()


def hkdf_expand_sha384(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 48:
        raise ValueError("HKDF-SHA-384 output length must be in 0..12240 bytes")
    n = (length + 47) // 48
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha384).digest()
        okm.extend(t)
    return bytes(okm[:length])


def hkdf_sha384(ikm: bytes, salt: bytes = b"", info: bytes = b"", length: int = 48) -> bytes:
    return hkdf_expand_sha384(hkdf_extract_sha384(salt, ikm), info, length)


class HkdfSha384Cipher:
    name = "HKDF-SHA-384"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        self.key = bytes(key)
        self.salt = bytes(nonce)
        self.variant = variant or "HKDF-SHA-384"
        self.okm_len = int(counter) if counter > 0 else 48

    def digest(self, info: bytes) -> bytes:
        return hkdf_sha384(self.key, salt=self.salt, info=info, length=self.okm_len)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
