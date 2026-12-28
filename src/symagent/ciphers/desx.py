"""DESX (Rivest 1984 / Kilian-Rogaway CRYPTO 1996 FX Construction).

Implements key-whitened DES:
    DESX_{K, K1, K2}(P) = K2 ^ DES_K(P ^ K1)
with 192-bit encoded key (8-byte DES key K || 8-byte pre-whitening K1 ||
8-byte post-whitening K2, 184 effective key bits). Serves as the canonical
FX construction for Slide, MitM, and Grover-meets-Simon (ASIACRYPT 2017) studies.
"""

from __future__ import annotations

from .des import DesCipher


def _xor8(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class DesxCipher:
    name = "DESX"

    def __init__(self, key: bytes, *, variant: str = "DESX-184"):
        if len(key) != 24:
            raise ValueError("DESX expects 24-byte key (8B DES K || 8B K1 || 8B K2)")
        self.k_des = bytes(key[:8])
        self.k1 = bytes(key[8:16])
        self.k2 = bytes(key[16:24])
        self.des = DesCipher(self.k_des)
        self.variant = variant

    def encrypt_block(self, pt: bytes) -> bytes:
        if len(pt) != 8:
            raise ValueError("DESX block size is 8 bytes")
        return _xor8(self.des.encrypt_block(_xor8(pt, self.k1)), self.k2)

    def decrypt_block(self, ct: bytes) -> bytes:
        if len(ct) != 8:
            raise ValueError("DESX block size is 8 bytes")
        return _xor8(self.des.decrypt_block(_xor8(ct, self.k2)), self.k1)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
