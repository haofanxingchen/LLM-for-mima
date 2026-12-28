"""NIST SP 800-185 KMAC128 & KMAC256 Keccak Message Authentication Codes.

Sponge-based native keyed MAC & PRF built directly on cSHAKE128/cSHAKE256 with
function name N="KMAC", padded key encoding bytepad(encode_string(K), rate),
and unambiguous output length right_encode(L_bits). Immune to length-extension.
"""

from __future__ import annotations

from .base import BlockCipher
from .cshake import bytepad, cshake128, cshake256, encode_string, right_encode


def kmac128(key: bytes, data: bytes, out_len: int = 32, *, custom: bytes = b"", xof: bool = False) -> bytes:
    """NIST SP 800-185 Section 4.3.1 KMAC128."""
    new_x = bytepad(encode_string(key), 168) + data + right_encode(0 if xof else out_len * 8)
    return cshake128(new_x, out_len, func_name=b"KMAC", custom=custom)


def kmac256(key: bytes, data: bytes, out_len: int = 64, *, custom: bytes = b"", xof: bool = False) -> bytes:
    """NIST SP 800-185 Section 4.3.1 KMAC256."""
    new_x = bytepad(encode_string(key), 136) + data + right_encode(0 if xof else out_len * 8)
    return cshake256(new_x, out_len, func_name=b"KMAC", custom=custom)


class KmacCipher:
    block_bytes = 32

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        self.key = key
        self.custom = nonce
        self.key_bytes = len(key)
        self.variant = variant or "KMAC128"

    def digest(self, msg: bytes) -> bytes:
        if "256" in self.variant:
            return kmac256(self.key, msg, 64, custom=self.custom)
        return kmac128(self.key, msg, 32, custom=self.custom)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
