"""ChaCha8 (Bernstein 2008 8-Round ARX Stream Cipher & Frontier Cryptanalysis Target).

Reuses SymAgent's verified `chacha_xor(..., rounds=8)` core.
Actively benchmarked in EUROCRYPT 2020/2022/2024 differential-linear cryptanalysis
(7–7.25/8 rounds broken vs full 8 rounds).
"""

from __future__ import annotations

from .chacha12 import chacha_xor


class ChaCha8Cipher:
    name = "ChaCha8"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(12)
        self.variant = variant or "ChaCha8"
        self.counter = int(counter)

    def encrypt_bytes(self, data: bytes) -> bytes:
        return chacha_xor(self.key, self.nonce, data, counter=self.counter, rounds=8)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
