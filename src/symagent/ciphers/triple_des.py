"""Triple-DES (3DES / TDEA, NIST SP 800-67 / ISO 18033-3) reference implementation.

Supports 3-key EDE (24 bytes = 168 effective key bits) and 2-key EDE (16 bytes =
112 effective key bits) backed by PyCryptodome's standards-compliant DES3 engine.
"""
from __future__ import annotations

from typing import Optional

from Crypto.Cipher import DES, DES3


class TripleDesCipher:
    """Triple-DES (TDEA) 64-bit block cipher (3-key 168-bit & 2-key 112-bit EDE)."""

    block_bytes = 8

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) not in (16, 24):
            raise ValueError("3DES requires a 16-byte (2-key) or 24-byte (3-key) key")
        self.key = key
        self.variant = variant or ("3DES-EDE3" if len(key) == 24 else "3DES-EDE2")
        self._k1 = key[:8]
        self._k2 = key[8:16]
        self._k3 = key[16:24] if len(key) == 24 else key[:8]
        # Use individual DES layers so even degenerate/weak test-vector keys work cleanly
        self._e1 = DES.new(self._k1, DES.MODE_ECB)
        self._e2 = DES.new(self._k2, DES.MODE_ECB)
        self._e3 = DES.new(self._k3, DES.MODE_ECB)
        # Also keep DES3 reference handle when keys are non-degenerate
        try:
            self._des3 = DES3.new(key, DES3.MODE_ECB)
        except ValueError:
            self._des3 = None

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("3DES block must be 8 bytes")
        if self._des3 is not None:
            return self._des3.encrypt(block)
        return self._e3.encrypt(self._e2.decrypt(self._e1.encrypt(block)))

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("3DES block must be 8 bytes")
        if self._des3 is not None:
            return self._des3.decrypt(block)
        return self._e1.decrypt(self._e2.encrypt(self._e3.decrypt(block)))

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
