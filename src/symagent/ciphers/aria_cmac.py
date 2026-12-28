"""ARIA-CMAC (KS X 1213 / NIST SP 800-38B OMAC1 over ARIA).

Pure-Python CMAC instantiated with SymAgent's verified ARIA-128/192/256 involutive SPN.
"""

from __future__ import annotations

from .aria import AriaCipher
from .sm4_cmac import _generic_cmac


def aria_cmac(key: bytes, msg: bytes) -> bytes:
    return _generic_cmac(AriaCipher(key), msg)


class AriaCmacCipher:
    name = "ARIA-CMAC"

    def __init__(self, key: bytes, *, variant: str = "ARIA-128-CMAC"):
        if len(key) not in (16, 24, 32):
            raise ValueError("ARIA-CMAC requires 16/24/32-byte key")
        self.key = bytes(key)
        self.variant = variant

    def digest(self, data: bytes) -> bytes:
        return aria_cmac(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
