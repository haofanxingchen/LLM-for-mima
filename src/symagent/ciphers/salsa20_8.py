"""Salsa20/8 (Bernstein 2005/2008 8-Round ARX Stream Cipher & scrypt Core).

Exact 8-round (4 double-round) Salsa20 stream cipher, deployed inside IETF RFC 7914
`scrypt` and the landmark benchmark target of Aumasson-Fischer-Khazaei-Meier-Rechberger
(FSE 2008) Probabilistic Neutral Bits (PNB) differential-linear key recovery.
"""

from __future__ import annotations

from .salsa20_12 import salsa20_xor


class Salsa20_8Cipher:
    name = "Salsa20/8"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(8)
        self.variant = variant or "Salsa20/8"
        self.counter = int(counter)

    def encrypt_bytes(self, data: bytes) -> bytes:
        return salsa20_xor(self.key, self.nonce, data, counter=self.counter, rounds=8)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
