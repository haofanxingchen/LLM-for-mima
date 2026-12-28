"""Reference implementation of GHASH universal hash over GF(2^128) (NIST SP 800-38D).

Implements Horner-rule polynomial evaluation H_k(X_1, ..., X_m) = sum X_i * H^{m-i+1}
modulo x^128 + x^7 + x^2 + x + 1 in NIST SP 800-38D bit-reflected representation.
"""

from __future__ import annotations

from typing import Optional

from .aes_gcm import gf128_mul


def ghash_raw(h_key: bytes, data: bytes) -> bytes:
    """Evaluate raw NIST SP 800-38D GHASH_H(data) over 16-byte blocks (zero-padded if partial)."""
    if len(h_key) != 16:
        raise ValueError("GHASH subkey H must be 16 bytes (128 bits)")
    h_int = int.from_bytes(h_key, "big")
    rem = len(data) % 16
    buf = data if rem == 0 else data + bytes(16 - rem)
    y = 0
    for off in range(0, len(buf), 16):
        blk = int.from_bytes(buf[off : off + 16], "big")
        y = gf128_mul(y ^ blk, h_int)
    return y.to_bytes(16, "big")


class GhashMac:
    """NIST SP 800-38D GHASH universal hash adapter for SymAgent."""

    key_bytes = 16
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("GHASH subkey H must be 16 bytes")
        self.key = key
        self.variant = variant or "GHASH-128"

    def digest(self, msg: bytes) -> bytes:
        return ghash_raw(self.key, msg)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
