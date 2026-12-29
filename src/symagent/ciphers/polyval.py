"""POLYVAL Universal Hash Function over GF(2^128) (IETF RFC 8452 Section 3).

Little-endian GHASH sibling deployed inside AES-GCM-SIV (RFC 8452) and
HPolyC/Polyval-based MACs over F_2[x] / (x^128 + x^127 + x^126 + x^121 + 1).
Cross-verified bit-for-bit against RFC 8452 Appendix A official test vectors.
"""

from __future__ import annotations

from typing import Optional

from .aes_gcm_siv import polyval, polyval_mul


def polyval_digest(h_key: bytes, data: bytes) -> bytes:
    """Compute 16-byte POLYVAL(H, data); zero-pads trailing partial block if needed."""
    if len(h_key) != 16:
        raise ValueError("POLYVAL requires a 16-byte hash key H")
    rem = len(data) % 16
    padded = data if rem == 0 else data + bytes(16 - rem)
    return polyval(h_key, padded)


class PolyvalMac:
    name = "POLYVAL"
    key_bytes = 16
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        if len(key) != 16:
            raise ValueError("POLYVAL requires a 16-byte key H")
        self.key = bytes(key)
        self.variant = variant or "POLYVAL-128"

    def digest(self, data: bytes) -> bytes:
        return polyval_digest(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)


__all__ = ["PolyvalMac", "polyval", "polyval_digest", "polyval_mul"]
