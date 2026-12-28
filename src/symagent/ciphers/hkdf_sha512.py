"""HKDF-SHA-512 (IETF RFC 5869 Extract-and-Expand KDF over HMAC-SHA-512).

Category-5 post-quantum-strength key derivation function built directly over
SymAgent's verified `hmac_sha512` engine.
"""

from __future__ import annotations

from .hmac_sha512 import hmac_sha512


def hkdf_sha512_extract(salt: bytes, ikm: bytes) -> bytes:
    actual_salt = salt if salt else bytes(64)
    return hmac_sha512(actual_salt, ikm)


def hkdf_sha512_expand(prk: bytes, info: bytes, length: int = 64) -> bytes:
    hlen = 64
    n = (length + hlen - 1) // hlen
    if n > 255:
        raise ValueError("HKDF-SHA-512 max output length is 255 * 64 bytes")
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac_sha512(prk, t + info + bytes([i]))
        okm.extend(t)
    return bytes(okm[:length])


def hkdf_sha512(ikm: bytes, salt: bytes = b"", info: bytes = b"", length: int = 64) -> bytes:
    prk = hkdf_sha512_extract(salt, ikm)
    return hkdf_sha512_expand(prk, info, length)


class HkdfSha512Cipher:
    name = "HKDF-SHA-512"

    def __init__(self, key: bytes, *, variant: str = "HKDF-SHA-512", salt: bytes = b"", length: int = 64):
        self.ikm = bytes(key)
        self.salt = bytes(salt)
        self.variant = variant
        self.length = int(length)

    def digest(self, info: bytes) -> bytes:
        return hkdf_sha512(self.ikm, self.salt, info, self.length)

    def digest_hex(self, info_hex: str) -> str:
        return self.digest(bytes.fromhex(info_hex)).hex()

    def encrypt_hex(self, info_hex: str) -> str:
        return self.digest_hex(info_hex)
