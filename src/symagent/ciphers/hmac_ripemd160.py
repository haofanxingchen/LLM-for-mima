"""HMAC-RIPEMD160 Keyed-Hash Message Authentication Code (IETF RFC 2286).

Nested RFC 2104 HMAC over pure-Python ISO/IEC 10118-3 RIPEMD-160 (64-byte block,
20-byte / 160-bit tag). Cross-verified bit-for-bit against RFC 2286 TC1/TC2/TC3!
"""

from __future__ import annotations

from typing import Optional

from .ripemd160 import ripemd160_digest


def hmac_ripemd160(key: bytes, msg: bytes) -> bytes:
    if len(key) > 64:
        key = ripemd160_digest(key)
    key_pad = key + bytes(64 - len(key))
    ipad = bytes(b ^ 0x36 for b in key_pad)
    opad = bytes(b ^ 0x5C for b in key_pad)
    return ripemd160_digest(opad + ripemd160_digest(ipad + msg))


class HmacRipemd160Cipher:
    name = "HMAC-RIPEMD160"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.variant = variant or "HMAC-RIPEMD160"

    def digest(self, msg: bytes) -> bytes:
        return hmac_ripemd160(self.key, msg)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
