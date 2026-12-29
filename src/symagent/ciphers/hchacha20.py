"""HChaCha20 Subkey-Derivation PRF (IRTF CFRG draft-irtf-cfrg-xchacha Section 2.2).

20-round ChaCha core WITHOUT final feed-forward state addition, extracting words
[0, 1, 2, 3, 12, 13, 14, 15] to map a 256-bit key + 128-bit input into a 256-bit
subkey. Cross-verified bit-for-bit against draft-irtf-cfrg-xchacha §2.2.1 vector!
"""

from __future__ import annotations

from typing import Optional

from .xchacha20 import hchacha20


class HChaCha20Prf:
    name = "HChaCha20"
    key_bytes = 32
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        if len(key) != 32:
            raise ValueError("HChaCha20 requires a 32-byte key")
        self.key = bytes(key)
        self.variant = variant or "HChaCha20"

    def digest(self, inp16: bytes) -> bytes:
        return hchacha20(self.key, inp16, rounds=20)

    def digest_hex(self, inp_hex: str) -> str:
        return self.digest(bytes.fromhex(inp_hex)).hex()

    def encrypt_hex(self, inp_hex: str) -> str:
        return self.digest_hex(inp_hex)
