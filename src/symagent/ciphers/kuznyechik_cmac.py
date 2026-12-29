"""GOST R 34.13-2015 §5.6 / IETF RFC 7801 Kuznyechik-CMAC (OMAC1).

Pure-Python 128-bit OMAC1/CMAC over SymAgent's verified Kuznyechik block cipher,
matching GOST R 34.13-2015 Appendix A.1.6 official test vector (336f4d296059fbe3) bit-for-bit.
"""
from __future__ import annotations

from typing import Optional

from .kuznyechik import KuznyechikCipher
from .sm4_cmac import _generic_cmac


def kuznyechik_cmac(key: bytes, msg: bytes) -> bytes:
    """Compute full 16-byte GOST R 34.13-2015 OMAC1/CMAC tag using Kuznyechik."""
    return _generic_cmac(KuznyechikCipher(key), msg)


class KuznyechikCmacCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        if len(key) != 32:
            raise ValueError("Kuznyechik-CMAC requires a 32-byte (256-bit) key")
        self.key = bytes(key)
        self.variant = variant or "Kuznyechik-CMAC"

    def digest(self, data: bytes) -> bytes:
        return kuznyechik_cmac(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
