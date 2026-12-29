"""RFC 5869 Extract-and-Expand HKDF Instantiated with BLAKE2b-512."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional


def hkdf_blake2b(ikm: bytes, *, salt: bytes = b"", info: bytes = b"", length: int = 64) -> bytes:
    hlen = 64
    if length < 0 or length > 255 * hlen:
        raise ValueError("HKDF-BLAKE2b length out of RFC 5869 bounds")
    actual_salt = salt if salt else bytes(hlen)
    prk = hmac.new(actual_salt, ikm, hashlib.blake2b).digest()
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.blake2b).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


class HkdfBlake2bCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.ikm = bytes(key)
        self.salt = bytes(nonce)
        self.variant = variant or "HKDF-BLAKE2b"

    def derive(self, info: bytes = b"", length: int = 64) -> bytes:
        return hkdf_blake2b(self.ikm, salt=self.salt, info=info, length=length)

    def digest_hex(self, info_hex: str) -> str:
        return self.derive(bytes.fromhex(info_hex), length=64).hex()

    def encrypt_hex(self, info_hex: str) -> str:
        return self.digest_hex(info_hex)
