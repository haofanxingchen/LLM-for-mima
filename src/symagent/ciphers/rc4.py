"""RC4 (ARCFOUR) byte-oriented stream cipher (Ronald Rivest 1987 / RFC 6229).

Classic 256-byte permutation stream cipher with Key Scheduling Algorithm (KSA)
and Pseudo-Random Generation Algorithm (PRGA), historically analyzed for
FMS, Mantin, Royal Holloway (AlFardan et al. 2013), and NOMORE (2015) biases.
"""
from __future__ import annotations

from typing import Optional


class Rc4Cipher:
    """RC4 stream cipher reference implementation compatible with RFC 6229 KATs."""

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if not (1 <= len(key) <= 256):
            raise ValueError("RC4 key must be 1..256 bytes")
        self.key = key
        self.variant = variant or "RC4"
        self.drop = counter

    def keystream(self, n_bytes: int) -> bytes:
        s = list(range(256))
        j = 0
        klen = len(self.key)
        for i in range(256):
            j = (j + s[i] + self.key[i % klen]) & 0xFF
            s[i], s[j] = s[j], s[i]
        i = j = 0
        for _ in range(self.drop):
            i = (i + 1) & 0xFF
            j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
        out = bytearray(n_bytes)
        for idx in range(n_bytes):
            i = (i + 1) & 0xFF
            j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
            out[idx] = s[(s[i] + s[j]) & 0xFF]
        return bytes(out)

    def encrypt_bytes(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
