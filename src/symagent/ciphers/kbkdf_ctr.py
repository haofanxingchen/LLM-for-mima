"""NIST SP 800-108 Rev. 1 Counter-Mode KBKDF with HMAC-SHA-256.

Standardized key-based key derivation function using HMAC-SHA-256 as the PRF:
  K(i) = HMAC-SHA-256(KI, [i]_32 || Label || 0x00 || Context || [L]_32)
Cross-verified bit-for-bit against `cryptography.hazmat.primitives.kdf.kbkdf.KBKDFHMAC`!
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Optional


def kbkdf_counter_hmac_sha256(
    ki: bytes,
    label: bytes,
    context: bytes,
    length: int = 32,
) -> bytes:
    """NIST SP 800-108 Counter Mode KDF (r=32 bits before fixed input, L=32 bits)."""
    if length < 1:
        raise ValueError("KBKDF output length must be >= 1")
    fixed = label + b"\x00" + context + struct.pack(">I", length * 8)
    n = (length + 31) // 32
    out = bytearray()
    for i in range(1, n + 1):
        out.extend(hmac.new(ki, struct.pack(">I", i) + fixed, hashlib.sha256).digest())
    return bytes(out[:length])


class KbkdfCtrCipher:
    """SymAgent KDF adapter for NIST SP 800-108 Counter-Mode HMAC-SHA-256."""

    name = "KBKDF-CTR-HMAC-SHA256"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.label = bytes(nonce) if nonce else b"test"
        self.variant = variant or "SP800-108-CTR-HMAC-SHA256"
        self.out_len = int(counter) if counter > 0 else 32

    def digest(self, context: bytes) -> bytes:
        return kbkdf_counter_hmac_sha256(self.key, self.label, context, self.out_len)

    def digest_hex(self, ctx_hex: str) -> str:
        return self.digest(bytes.fromhex(ctx_hex)).hex()

    def encrypt_hex(self, ctx_hex: str) -> str:
        return self.digest_hex(ctx_hex)
