"""HKDF-SHA-256 HMAC-based Extract-and-Expand Key Derivation Function (IETF RFC 5869).

Standard two-stage symmetric KDF used in TLS 1.3 (RFC 8446), Signal, WireGuard,
and Noise Protocol Framework.
"""

from __future__ import annotations

import hashlib
import hmac

from .base import BlockCipher


def hkdf_extract_sha256(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 Section 2.2: PRK = HMAC-SHA-256(salt, IKM)."""
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_sha256(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 Section 2.3: OKM = T(1) || T(2) || ... truncated to `length` bytes."""
    if length < 0 or length > 255 * 32:
        raise ValueError("HKDF-SHA-256 output length must be in 0..8160 bytes")
    n = (length + 31) // 32
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm.extend(t)
    return bytes(okm[:length])


def hkdf_sha256(ikm: bytes, salt: bytes = b"", info: bytes = b"", length: int = 42) -> bytes:
    prk = hkdf_extract_sha256(salt, ikm)
    return hkdf_expand_sha256(prk, info, length)


class HkdfSha256Cipher:
    """SymAgent adapter: key = IKM; nonce = salt; plaintext = info; returns 42-byte OKM."""

    block_bytes = 42

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        self.key = key
        self.salt = nonce
        self.key_bytes = len(key)
        self.okm_len = counter if counter > 0 else 42

    def digest(self, info: bytes) -> bytes:
        return hkdf_sha256(self.key, salt=self.salt, info=info, length=self.okm_len)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
