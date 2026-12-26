"""AES-GCM (NIST SP 800-38D) AEAD cipher with explicit GHASH over GF(2^128).

Provides standard AES-128/192/256-GCM authenticated encryption plus direct
GHASH polynomial helpers for demonstrating Joux's Forbidden Attack (nonce reuse).
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MASK128 = (1 << 128) - 1
# GHASH polynomial x^128 + x^7 + x^2 + x + 1 in reflected bit order: 0xE1 << 120
R_POLY = 0xE1000000000000000000000000000000


def gf128_mul(x: int, y: int) -> int:
    """Multiply two 128-bit elements in NIST SP 800-38D GHASH field GF(2^128)."""
    z = 0
    v = x & MASK128
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= R_POLY
    return z & MASK128


def ghash(h_int: int, aad: bytes, ct: bytes) -> int:
    """Compute NIST SP 800-38D GHASH_H(aad, ct) as a 128-bit integer."""
    def _pad16(data: bytes) -> bytes:
        rem = len(data) % 16
        return data if rem == 0 else data + bytes(16 - rem)

    y = 0
    buf = _pad16(aad) + _pad16(ct) + struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    for i in range(0, len(buf), 16):
        blk = int.from_bytes(buf[i : i + 16], "big")
        y = gf128_mul(y ^ blk, h_int)
    return y


class AesGcmCipher:
    """NIST SP 800-38D AES-GCM AEAD wrapper compatible with SymAgent KAT verifier."""

    block_bytes = 16

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-GCM key must be 16, 24, or 32 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.nonce = nonce if nonce else bytes(12)
        self.variant = variant or f"AES-{len(key) * 8}-GCM"
        self.counter = counter
        self._aead = AESGCM(key)

    def hash_subkey(self) -> int:
        enc = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
        h = enc.update(bytes(16)) + enc.finalize()
        return int.from_bytes(h, "big")

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        out = self._aead.encrypt(self.nonce, plaintext, aad or None)
        return out[:-16], out[-16:]

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return self._aead.decrypt(self.nonce, ciphertext + tag, aad or None)

    def encrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        return self._aead.encrypt(self.nonce, data, aad or None)

    def decrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        return self._aead.decrypt(self.nonce, data, aad or None)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
