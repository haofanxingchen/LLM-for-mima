"""HKDF-SM3 Extract-and-Expand KDF (IETF RFC 8998 / RFC 5869 / GB/T 32905-2016).

Two-stage symmetric key derivation function standardized in IETF RFC 8998 for
TLS 1.3 ShangMi cipher suites (`TLS_SM4_GCM_SM3` and `TLS_SM4_CCM_SM3`),
built over SymAgent's pure-Python OpenSSL-verified `hmac_sm3`.
"""

from __future__ import annotations

from .hmac_sm3 import hmac_sm3


def hkdf_extract_sm3(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 Section 2.2 with SM3: PRK = HMAC-SM3(salt, IKM)."""
    if not salt:
        salt = b"\x00" * 32
    return hmac_sm3(salt, ikm)


def hkdf_expand_sm3(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 Section 2.3 with SM3: OKM = T(1) || T(2) || ... truncated to `length` bytes."""
    if length < 0 or length > 255 * 32:
        raise ValueError("HKDF-SM3 output length must be in 0..8160 bytes")
    n = (length + 31) // 32
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac_sm3(prk, t + info + bytes([i]))
        okm.extend(t)
    return bytes(okm[:length])


def hkdf_sm3(ikm: bytes, salt: bytes = b"", info: bytes = b"", length: int = 42) -> bytes:
    prk = hkdf_extract_sm3(salt, ikm)
    return hkdf_expand_sm3(prk, info, length)


class HkdfSm3Cipher:
    """SymAgent KDF adapter: key = IKM; nonce = salt; plaintext = info; returns OKM."""

    name = "HKDF-SM3"
    block_bytes = 42

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        self.key = bytes(key)
        self.salt = bytes(nonce)
        self.variant = variant or "HKDF-SM3"
        self.okm_len = int(counter) if counter > 0 else 42

    def digest(self, info: bytes) -> bytes:
        return hkdf_sm3(self.key, salt=self.salt, info=info, length=self.okm_len)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
