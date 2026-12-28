"""Camellia-CMAC (ISO/IEC 9797-1 / OMAC1 over ISO 18033-3 Camellia).

Pure-Python CMAC instantiated with SymAgent's verified Camellia-128/192/256 cipher.
"""

from __future__ import annotations

from .camellia import CamelliaCipher
from .sm4_cmac import _generic_cmac


def camellia_cmac(key: bytes, msg: bytes) -> bytes:
    return _generic_cmac(CamelliaCipher(key), msg)


class CamelliaCmacCipher:
    name = "Camellia-CMAC"

    def __init__(self, key: bytes, *, variant: str = "Camellia-128-CMAC"):
        if len(key) not in (16, 24, 32):
            raise ValueError("Camellia-CMAC requires 16/24/32-byte key")
        self.key = bytes(key)
        self.variant = variant

    def digest(self, data: bytes) -> bytes:
        return camellia_cmac(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
