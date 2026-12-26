"""XChaCha20 (IETF draft-irtf-cfrg-xchacha) 192-bit extended-nonce stream cipher.

Uses HChaCha20 (20-round ChaCha core without final state addition) to derive
a 256-bit subkey from the 256-bit key and first 128 bits of the 192-bit nonce,
then runs standard RFC 8439 ChaCha20 with the remaining 64-bit nonce.
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .stream import ChaCha20Cipher

MASK32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def _qr(s: List[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & MASK32; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32; s[b] = _rotl32(s[b] ^ s[c], 7)


def hchacha20(key: bytes, nonce16: bytes, rounds: int = 20) -> bytes:
    """IETF CFRG Section 2.2 HChaCha20 subkey derivation (32 bytes)."""
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("HChaCha20 requires 32-byte key and 16-byte nonce")
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s.extend(struct.unpack("<8I", key))
    s.extend(struct.unpack("<4I", nonce16))
    for _ in range(rounds // 2):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13)
        _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12)
        _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)
    return struct.pack("<8I", s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15])


class XChaCha20Cipher:
    """XChaCha20 256-bit key, 192-bit nonce stream cipher."""

    block_bytes = 64
    key_bytes = 32
    nonce_bytes = 24

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 1,
    ):
        if len(key) != 32:
            raise ValueError("XChaCha20 key must be 32 bytes")
        self.key = key
        self.nonce = nonce if nonce else bytes(24)
        if len(self.nonce) != 24:
            raise ValueError("XChaCha20 nonce must be 24 bytes")
        self.variant = variant or "XChaCha20"
        self.counter = counter
        self.subkey = hchacha20(self.key, self.nonce[:16])
        self._inner = ChaCha20Cipher(self.subkey, b"\x00\x00\x00\x00" + self.nonce[16:], counter=counter)

    def encrypt_bytes(self, data: bytes) -> bytes:
        return self._inner.encrypt_bytes(data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self._inner.decrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
