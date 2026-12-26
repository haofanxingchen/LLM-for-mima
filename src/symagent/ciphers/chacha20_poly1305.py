"""Reference implementation of AEAD_CHACHA20_POLY1305 (IETF RFC 8439 Section 2.8).

Combines the IETF 96-bit-nonce ChaCha20 stream cipher (block counter 0 for
one-time Poly1305 key generation, counter >= 1 for encryption) with Poly1305
over ``F_{2^130 - 5}``.
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from .poly1305 import poly1305_mac
from .stream import ChaCha20Cipher

RFC8439_282_AAD = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else bytes(16 - rem)


def chacha20_poly1305_otk(key: bytes, nonce: bytes) -> bytes:
    """RFC 8439 §2.6: generate 32-byte Poly1305 one-time key using block counter 0."""
    return ChaCha20Cipher(key, nonce, counter=0).encrypt_bytes(bytes(32))


def chacha20_poly1305_mac_data(aad: bytes, ciphertext: bytes) -> bytes:
    """RFC 8439 §2.8: construct the padded MAC input for Poly1305."""
    return (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )


def chacha20_poly1305_seal(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> Tuple[bytes, bytes]:
    """Encrypt ``plaintext`` and authenticate ``(aad, ciphertext)`` per RFC 8439 §2.8."""
    if len(key) != 32:
        raise ValueError("ChaCha20-Poly1305 requires a 32-byte key")
    if len(nonce) != 12:
        raise ValueError("ChaCha20-Poly1305 requires a 12-byte IETF nonce")
    otk = chacha20_poly1305_otk(key, nonce)
    ciphertext = ChaCha20Cipher(key, nonce, counter=1).encrypt_bytes(plaintext)
    tag = poly1305_mac(otk, chacha20_poly1305_mac_data(aad, ciphertext))
    return ciphertext, tag


def chacha20_poly1305_open(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> bytes:
    """Verify Poly1305 tag and decrypt ``ciphertext`` per RFC 8439 §2.8."""
    if len(tag) != 16:
        raise ValueError("Poly1305 tag must be 16 bytes")
    otk = chacha20_poly1305_otk(key, nonce)
    expected = poly1305_mac(otk, chacha20_poly1305_mac_data(aad, ciphertext))
    if expected != tag:
        raise ValueError("ChaCha20-Poly1305 authentication tag mismatch")
    return ChaCha20Cipher(key, nonce, counter=1).decrypt_bytes(ciphertext)


class ChaCha20Poly1305Cipher:
    """RFC 8439 AEAD_CHACHA20_POLY1305 adapter compatible with ``symagent verify``."""

    key_bytes = 32
    nonce_bytes = 12
    block_bytes = 64

    def __init__(
        self,
        key: bytes,
        nonce: bytes,
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) != 32:
            raise ValueError("ChaCha20-Poly1305 key must be 32 bytes")
        if len(nonce) != 12:
            raise ValueError("ChaCha20-Poly1305 nonce must be 12 bytes")
        self.key = key
        self.nonce = nonce
        self.variant = variant or "AEAD_CHACHA20_POLY1305"
        self.default_aad = RFC8439_282_AAD if "RFC8439-2.8.2" in self.variant else b""

    def seal(self, plaintext: bytes, aad: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        return chacha20_poly1305_seal(self.key, self.nonce, plaintext, self.default_aad if aad is None else aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: Optional[bytes] = None) -> bytes:
        return chacha20_poly1305_open(self.key, self.nonce, ciphertext, tag, self.default_aad if aad is None else aad)

    def encrypt_bytes(self, data: bytes, aad: Optional[bytes] = None) -> bytes:
        ct, tag = self.seal(data, aad=aad)
        return ct + tag

    def decrypt_bytes(self, data: bytes, aad: Optional[bytes] = None) -> bytes:
        if len(data) < 16:
            raise ValueError("ChaCha20-Poly1305 ciphertext must include 16-byte tag")
        return self.open(data[:-16], data[-16:], aad=aad)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
