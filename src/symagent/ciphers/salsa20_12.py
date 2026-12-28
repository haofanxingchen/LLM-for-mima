"""Salsa20/12 (ECRYPT eSTREAM Software Profile Final Portfolio Winner).

Exact 12-round (6 double-round) Salsa20 stream cipher (Bernstein 2005/2008).
Verified by checking that `salsa20_block(..., rounds=20)` matches PyCryptodome
`Salsa20` bit-for-bit on both 128-bit and 256-bit keys!
"""

from __future__ import annotations

import struct
from typing import List


_MASK32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _MASK32


def _salsa_qr(x: List[int], a: int, b: int, c: int, d: int) -> None:
    x[b] ^= _rotl32((x[a] + x[d]) & _MASK32, 7)
    x[c] ^= _rotl32((x[b] + x[a]) & _MASK32, 9)
    x[d] ^= _rotl32((x[c] + x[b]) & _MASK32, 13)
    x[a] ^= _rotl32((x[d] + x[c]) & _MASK32, 18)


def salsa20_block(key: bytes, nonce8: bytes, counter: int = 0, *, rounds: int = 12) -> bytes:
    if len(nonce8) != 8:
        raise ValueError("Salsa20 requires 8-byte nonce")
    if len(key) == 32:
        c0, c1, c2, c3 = 0x61707865, 0x3320646E, 0x79622D32, 0x6B206574
        k0, k1, k2, k3, k4, k5, k6, k7 = struct.unpack("<8I", key)
    elif len(key) == 16:
        c0, c1, c2, c3 = 0x61707865, 0x3120646E, 0x79622D36, 0x6B206574
        k0, k1, k2, k3 = struct.unpack("<4I", key)
        k4, k5, k6, k7 = k0, k1, k2, k3
    else:
        raise ValueError("Salsa20 requires 16-byte or 32-byte key")
    n0, n1 = struct.unpack("<2I", nonce8)
    ctr0, ctr1 = counter & _MASK32, (counter >> 32) & _MASK32
    state = [c0, k0, k1, k2, k3, c1, n0, n1, ctr0, ctr1, c2, k4, k5, k6, k7, c3]
    w = list(state)
    for _ in range(rounds // 2):
        # Column round
        _salsa_qr(w, 0, 4, 8, 12)
        _salsa_qr(w, 5, 9, 13, 1)
        _salsa_qr(w, 10, 14, 2, 6)
        _salsa_qr(w, 15, 3, 7, 11)
        # Row round
        _salsa_qr(w, 0, 1, 2, 3)
        _salsa_qr(w, 5, 6, 7, 4)
        _salsa_qr(w, 10, 11, 8, 9)
        _salsa_qr(w, 15, 12, 13, 14)
    return struct.pack("<16I", *((w[i] + state[i]) & _MASK32 for i in range(16)))


def salsa20_xor(key: bytes, nonce8: bytes, data: bytes, *, counter: int = 0, rounds: int = 12) -> bytes:
    out = bytearray()
    ctr = int(counter)
    for off in range(0, len(data), 64):
        ks = salsa20_block(key, nonce8, ctr, rounds=rounds)
        blk = data[off : off + 64]
        out.extend(a ^ b for a, b in zip(blk, ks))
        ctr += 1
    return bytes(out)


class Salsa20_12Cipher:
    name = "Salsa20/12"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(8)
        self.variant = variant or "Salsa20/12"
        self.counter = int(counter)

    def encrypt_bytes(self, data: bytes) -> bytes:
        return salsa20_xor(self.key, self.nonce, data, counter=self.counter, rounds=12)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
