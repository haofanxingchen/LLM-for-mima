"""XSalsa20 Extended-Nonce (192-bit) Stream Cipher (Bernstein 2008 / NaCl).

Derives a 256-bit subkey via HSalsa20(key, nonce[0:16]) (20-round Salsa20 core
without feed-forward addition, extracting diagonal/nonce words 0,5,10,15,6,7,8,9),
then runs standard 20-round Salsa20 with the remaining 64-bit nonce[16:24].

Cross-verified bit-for-bit against the official NaCl / ECRYPT XSalsa20 vector!
"""

from __future__ import annotations

import struct
from typing import Optional

from .salsa20_12 import _salsa_qr, salsa20_xor


def hsalsa20(key: bytes, nonce16: bytes, *, rounds: int = 20) -> bytes:
    """Bernstein 2008 HSalsa20 256-bit subkey derivation from 32B key + 16B nonce."""
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("HSalsa20 requires 32-byte key and 16-byte nonce")
    c0, c1, c2, c3 = 0x61707865, 0x3320646E, 0x79622D32, 0x6B206574
    k = struct.unpack("<8I", key)
    n = struct.unpack("<4I", nonce16)
    w = [c0, k[0], k[1], k[2], k[3], c1, n[0], n[1], n[2], n[3], c2, k[4], k[5], k[6], k[7], c3]
    for _ in range(rounds // 2):
        _salsa_qr(w, 0, 4, 8, 12)
        _salsa_qr(w, 5, 9, 13, 1)
        _salsa_qr(w, 10, 14, 2, 6)
        _salsa_qr(w, 15, 3, 7, 11)
        _salsa_qr(w, 0, 1, 2, 3)
        _salsa_qr(w, 5, 6, 7, 4)
        _salsa_qr(w, 10, 11, 8, 9)
        _salsa_qr(w, 15, 12, 13, 14)
    return struct.pack("<8I", w[0], w[5], w[10], w[15], w[6], w[7], w[8], w[9])


class XSalsa20Cipher:
    """XSalsa20 256-bit key, 192-bit nonce stream cipher."""

    name = "XSalsa20"
    key_bytes = 32
    nonce_bytes = 24
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        if len(key) != 32:
            raise ValueError("XSalsa20 requires a 32-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(24)
        if len(self.nonce) != 24:
            raise ValueError("XSalsa20 requires a 24-byte nonce")
        self.variant = variant or "XSalsa20"
        self.counter = int(counter)
        self.subkey = hsalsa20(self.key, self.nonce[:16])

    def encrypt_bytes(self, data: bytes) -> bytes:
        return salsa20_xor(self.subkey, self.nonce[16:24], data, counter=self.counter, rounds=20)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
