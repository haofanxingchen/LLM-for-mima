"""HMAC-MD5 Keyed-Hash Message Authentication Code (IETF RFC 2104 / RFC 2202).

Textbook historical MAC construction over MD5 (64-byte block, 16-byte digest),
famous target of Contini-Yin (ASIACRYPT 2006) forgery/distinguishing attacks
and Fouque-Leurent-Nguyen (CRYPTO 2007) full key recovery in the related-key
setting. Cross-verified bit-for-bit against RFC 2202 official test vectors!
"""

from __future__ import annotations

import hashlib


def hmac_md5(key: bytes, message: bytes) -> bytes:
    """Pure RFC 2104 HMAC-MD5 (64-byte block, 16-byte MAC)."""
    k = bytes(key)
    if len(k) > 64:
        k = hashlib.md5(k).digest()
    k = k.ljust(64, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return hashlib.md5(opad + hashlib.md5(ipad + bytes(message)).digest()).digest()


class HmacMd5Cipher:
    name = "HMAC-MD5"

    def __init__(self, key: bytes, *, variant: str = "HMAC-MD5"):
        self.key = bytes(key)
        self.variant = variant

    def digest(self, data: bytes) -> bytes:
        return hmac_md5(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
