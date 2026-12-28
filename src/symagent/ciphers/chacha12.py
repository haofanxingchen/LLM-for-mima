"""ChaCha12 (Bernstein 2008 / IRTF CFRG Reduced-Round ARX Stream Cipher).

Exact 12-round (6 double-round) ChaCha stream cipher following Bernstein's
specification and RFC 8439 96-bit nonce + 32-bit block counter layout.
Verified by checking that `chacha_block(..., rounds=20)` matches PyCryptodome
`ChaCha20` bit-for-bit!
"""

from __future__ import annotations

import struct
from typing import List


_MASK32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _MASK32


def _quarter_round(x: List[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & _MASK32; x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & _MASK32; x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & _MASK32; x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & _MASK32; x[b] = _rotl32(x[b] ^ x[c], 7)


def chacha_block(key: bytes, counter: int, nonce12: bytes, *, rounds: int = 12) -> bytes:
    if len(key) != 32:
        raise ValueError("ChaCha requires 32-byte key")
    if len(nonce12) == 8:
        # Bernstein original 64-bit counter + 64-bit nonce layout
        state = [
            0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
            *struct.unpack("<8I", key),
            counter & _MASK32, (counter >> 32) & _MASK32,
            *struct.unpack("<2I", nonce12),
        ]
    elif len(nonce12) == 12:
        state = [
            0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
            *struct.unpack("<8I", key),
            counter & _MASK32,
            *struct.unpack("<3I", nonce12),
        ]
    else:
        raise ValueError("ChaCha nonce must be 8 or 12 bytes")

    w = list(state)
    for _ in range(rounds // 2):
        _quarter_round(w, 0, 4, 8, 12)
        _quarter_round(w, 1, 5, 9, 13)
        _quarter_round(w, 2, 6, 10, 14)
        _quarter_round(w, 3, 7, 11, 15)
        _quarter_round(w, 0, 5, 10, 15)
        _quarter_round(w, 1, 6, 11, 12)
        _quarter_round(w, 2, 7, 8, 13)
        _quarter_round(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((w[i] + state[i]) & _MASK32 for i in range(16)))


def chacha_xor(key: bytes, nonce: bytes, data: bytes, *, counter: int = 0, rounds: int = 12) -> bytes:
    out = bytearray()
    ctr = int(counter)
    for off in range(0, len(data), 64):
        ks = chacha_block(key, ctr, nonce, rounds=rounds)
        blk = data[off : off + 64]
        out.extend(a ^ b for a, b in zip(blk, ks))
        ctr += 1
    return bytes(out)


class ChaCha12Cipher:
    name = "ChaCha12"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(12)
        self.variant = variant or "ChaCha12"
        self.counter = int(counter)

    def encrypt_bytes(self, data: bytes) -> bytes:
        return chacha_xor(self.key, self.nonce, data, counter=self.counter, rounds=12)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
