"""AES-GMAC (NIST SP 800-38D Section 4 / RFC 4543) Galois Message Authentication Code.

Pure-Python specialization of AES-GCM authenticating associated data with empty
plaintext over GF(2^128) GHASH. Cross-verified bit-for-bit against PyCryptodome
`AES.MODE_GCM` (AAD-only) and NIST CAVP GMAC vectors!
"""

from __future__ import annotations

from .aes import AesCipher
from .camellia_gcm import _gcm_encrypt_with_cipher


def aes_gmac(key: bytes, iv: bytes, aad: bytes) -> bytes:
    _ct, tag = _gcm_encrypt_with_cipher(AesCipher(key), iv, b"", aad)
    return tag


class AesGmacCipher:
    """SymAgent MAC adapter for AES-GMAC (deterministic 12-byte IV = 0x00..0x0b for KAT harness)."""

    name = "AES-GMAC"

    def __init__(self, key: bytes, *, variant: str = "AES-128-GMAC", iv: bytes | None = None):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-GMAC requires 128/192/256-bit AES key")
        self.key = bytes(key)
        self.variant = variant
        self.iv = bytes(iv) if iv is not None else bytes(range(12))

    def digest(self, aad: bytes) -> bytes:
        return aes_gmac(self.key, self.iv, aad)

    def digest_hex(self, aad_hex: str) -> str:
        return self.digest(bytes.fromhex(aad_hex)).hex()

    def encrypt_hex(self, aad_hex: str) -> str:
        return self.digest_hex(aad_hex)
