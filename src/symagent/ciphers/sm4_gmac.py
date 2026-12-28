"""SM4-GMAC Galois Message Authentication Code (GB/T 32907 / NIST SP 800-38D / RFC 8998).

AAD-only specialization of SM4-GCM authenticating associated data with empty
plaintext over GF(2^128) GHASH using SymAgent's verified `Sm4GcmCipher`.
"""

from __future__ import annotations

from .sm4_gcm import sm4_gcm_encrypt


def sm4_gmac(key: bytes, iv: bytes, aad: bytes) -> bytes:
    _ct, tag = sm4_gcm_encrypt(key, iv, b"", aad)
    return tag


class Sm4GmacCipher:
    """SymAgent MAC adapter for SM4-GMAC (12-byte IV defaults to 0x00..0x0b if omitted)."""

    name = "SM4-GMAC"
    key_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        if len(key) != 16:
            raise ValueError("SM4-GMAC requires a 16-byte SM4 key")
        self.key = bytes(key)
        self.iv = bytes(nonce) if nonce else bytes(range(12))
        self.variant = variant or "SM4-GMAC"

    def digest(self, aad: bytes) -> bytes:
        return sm4_gmac(self.key, self.iv, aad)

    def digest_hex(self, aad_hex: str) -> str:
        return self.digest(bytes.fromhex(aad_hex)).hex()

    def encrypt_hex(self, aad_hex: str) -> str:
        return self.digest_hex(aad_hex)
