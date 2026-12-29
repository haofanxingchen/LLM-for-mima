"""BLAKE3 Key Derivation Mode (Official BLAKE3 Spec Section 2.2 ``derive_key``).

Two-stage domain-separated KDF:
1. Hash context string under ``DERIVE_KEY_CONTEXT = 1 << 5`` to a 32-byte context key;
2. Hash key material under ``DERIVE_KEY_MATERIAL = 1 << 6`` with that context key to
   produce arbitrary-length derived subkeys.
"""

from __future__ import annotations

import struct
from typing import Optional

from .blake3 import IV
from .blake3_keyed import _blake3_mode_digest

DERIVE_KEY_CONTEXT = 1 << 5
DERIVE_KEY_MATERIAL = 1 << 6


def blake3_derive_key(context: bytes, key_material: bytes, out_len: int = 32) -> bytes:
    """Compute official BLAKE3 ``derive_key(context, key_material)``."""
    ctx_key = _blake3_mode_digest(context, IV, DERIVE_KEY_CONTEXT, out_len=32)
    ctx_words = struct.unpack("<8I", ctx_key)
    return _blake3_mode_digest(key_material, ctx_words, DERIVE_KEY_MATERIAL, out_len=out_len)


class Blake3KdfCipher:
    name = "BLAKE3-KDF"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        """``key`` = key material, ``nonce`` = UTF-8 context bytes, ``counter`` = output length."""
        self.key_material = bytes(key)
        self.context = bytes(nonce)
        self.variant = variant or "BLAKE3-KDF"
        self.out_len = int(counter) if counter > 0 else 32

    def digest(self, data: bytes) -> bytes:
        # Allow passing key_material as data when key is empty, or context as nonce and extra material as data
        mat = self.key_material + data
        return blake3_derive_key(self.context, mat, out_len=self.out_len)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
