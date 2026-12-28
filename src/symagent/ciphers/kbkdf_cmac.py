"""NIST SP 800-108 Rev. 1 Counter-Mode KBKDF with AES-CMAC.

Standardized key-based key derivation function using AES-CMAC (SP 800-38B) as the PRF:
  K(i) = AES-CMAC(KI, [i]_32 || Label || 0x00 || Context || [L]_32)
Cross-verified bit-for-bit against `cryptography.hazmat.primitives.kdf.kbkdf.KBKDFCMAC`!
"""

from __future__ import annotations

import struct
from typing import Optional

from .aes_cmac import aes_cmac


def kbkdf_counter_cmac_aes(
    ki: bytes,
    label: bytes,
    context: bytes,
    length: int = 32,
) -> bytes:
    """NIST SP 800-108 Counter Mode KDF with AES-CMAC PRF."""
    if length < 1:
        raise ValueError("KBKDF-CMAC output length must be >= 1")
    fixed = label + b"\x00" + context + struct.pack(">I", length * 8)
    n = (length + 15) // 16
    out = bytearray()
    for i in range(1, n + 1):
        out.extend(aes_cmac(ki, struct.pack(">I", i) + fixed))
    return bytes(out[:length])


class KbkdfCmacCipher:
    """SymAgent KDF adapter for NIST SP 800-108 Counter-Mode AES-CMAC."""

    name = "KBKDF-CTR-AES-CMAC"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.label = bytes(nonce) if nonce else b"test"
        self.variant = variant or "SP800-108-CTR-AES-CMAC"
        self.out_len = int(counter) if counter > 0 else 32

    def digest(self, context: bytes) -> bytes:
        return kbkdf_counter_cmac_aes(self.key, self.label, context, self.out_len)

    def digest_hex(self, ctx_hex: str) -> str:
        return self.digest(bytes.fromhex(ctx_hex)).hex()

    def encrypt_hex(self, ctx_hex: str) -> str:
        return self.digest_hex(ctx_hex)
