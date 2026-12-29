"""HSalsa20 Subkey-Derivation PRF (Bernstein 2008 / NaCl crypto_core_hsalsa20).

20-round Salsa20 core WITHOUT final feed-forward state addition, extracting words
[0, 5, 10, 15, 6, 7, 8, 9] to derive a 256-bit subkey from a 256-bit key and
128-bit input. Cross-verified bit-for-bit against the official NaCl HSalsa20 KAT!
"""

from __future__ import annotations

from typing import Optional

from .xsalsa20 import hsalsa20


class HSalsa20Prf:
    name = "HSalsa20"
    key_bytes = 32
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        if len(key) != 32:
            raise ValueError("HSalsa20 requires a 32-byte key")
        self.key = bytes(key)
        self.variant = variant or "HSalsa20"

    def digest(self, inp16: bytes) -> bytes:
        return hsalsa20(self.key, inp16, rounds=20)

    def digest_hex(self, inp_hex: str) -> str:
        return self.digest(bytes.fromhex(inp_hex)).hex()

    def encrypt_hex(self, inp_hex: str) -> str:
        return self.digest_hex(inp_hex)
