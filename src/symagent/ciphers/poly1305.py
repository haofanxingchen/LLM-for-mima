"""Reference implementation of the Poly1305 one-time authenticator (IETF RFC 8439).

Follows Bernstein (FSE 2005) and RFC 8439 Section 2.5:
polynomial evaluation over the prime field ``F_{2^130 - 5}`` with clamped
128-bit multiplier ``r`` and 128-bit one-time pad ``s``.
"""

from __future__ import annotations

from typing import Optional

PRIME_130_5 = (1 << 130) - 5
CLAMP_MASK = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
MASK_128 = (1 << 128) - 1


def poly1305_mac(key: bytes, msg: bytes) -> bytes:
    """Compute the 16-byte RFC 8439 Poly1305 tag for 32-byte one-time ``key`` and ``msg``."""
    if len(key) != 32:
        raise ValueError("Poly1305 requires a 32-byte (256-bit) one-time key")
    r = int.from_bytes(key[:16], "little") & CLAMP_MASK
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for off in range(0, len(msg), 16):
        chunk = msg[off:off + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % PRIME_130_5
    tag_int = (acc + s) & MASK_128
    return tag_int.to_bytes(16, "little")


class Poly1305Mac:
    """RFC 8439 Poly1305 MAC adapter with ``digest_hex`` for ``symagent verify``."""

    key_bytes = 32
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"",
                 variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("Poly1305 key must be 32 bytes")
        self.key = key
        self.variant = variant or "Poly1305"

    def digest(self, msg: bytes) -> bytes:
        return poly1305_mac(self.key, msg)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
