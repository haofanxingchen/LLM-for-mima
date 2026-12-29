"""Threefish-1024 Tweakable ARX Block Cipher (Skein v1.3 / Ferguson et al.).

1024-bit block & key (16 x uint64), 128-bit tweak, 80 rounds, exact Skein v1.3 Table-4
rotation schedule and 16-word permutation pi = (0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1).
"""
from __future__ import annotations

import struct
from typing import List, Optional

_MASK64 = 0xFFFFFFFFFFFFFFFF
_C240 = 0x1BD11BDAA9FC1A22

_ROT_1024 = (
    (24, 13, 8, 47, 8, 17, 22, 37),
    (38, 19, 10, 55, 49, 18, 23, 52),
    (33, 4, 51, 13, 34, 41, 59, 17),
    (5, 20, 48, 41, 47, 28, 16, 25),
    (41, 9, 37, 31, 12, 47, 44, 30),
    (16, 34, 56, 51, 4, 53, 42, 41),
    (31, 44, 47, 46, 19, 42, 44, 25),
    (9, 48, 35, 52, 23, 31, 37, 20),
)
_PERM_1024 = (0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1)
_INV_PERM_1024 = tuple(_PERM_1024.index(i) for i in range(16))


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _ror64(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & _MASK64


class Threefish1024Cipher:
    block_bytes = 128
    key_bytes = 128

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        if len(key) != 128:
            raise ValueError("Threefish-1024 requires a 128-byte (1024-bit) key")
        self.key = key
        self.rounds = 80
        self.variant = variant or "Threefish-1024"
        t_bytes = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        t0, t1 = struct.unpack("<2Q", t_bytes)
        self.ts = [t0, t1, t0 ^ t1]
        kw = list(struct.unpack("<16Q", key))
        kn = _C240
        for w in kw:
            kn ^= w
        self.ks = kw + [kn]

    def _subkey(self, s: int) -> List[int]:
        sk = [self.ks[(s + i) % 17] for i in range(16)]
        sk[13] = (sk[13] + self.ts[s % 3]) & _MASK64
        sk[14] = (sk[14] + self.ts[(s + 1) % 3]) & _MASK64
        sk[15] = (sk[15] + s) & _MASK64
        return sk

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 128:
            raise ValueError("Threefish-1024 block must be 128 bytes")
        v = list(struct.unpack("<16Q", block))
        for d in range(self.rounds):
            if d % 4 == 0:
                sk = self._subkey(d // 4)
                for i in range(16):
                    v[i] = (v[i] + sk[i]) & _MASK64
            rots = _ROT_1024[d & 7]
            for j in range(8):
                a, b = v[2 * j], v[2 * j + 1]
                a = (a + b) & _MASK64
                b = _rol64(b, rots[j]) ^ a
                v[2 * j], v[2 * j + 1] = a, b
            v = [v[_PERM_1024[i]] for i in range(16)]
        sk_f = self._subkey(self.rounds // 4)
        for i in range(16):
            v[i] = (v[i] + sk_f[i]) & _MASK64
        return struct.pack("<16Q", *v)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 128:
            raise ValueError("Threefish-1024 block must be 128 bytes")
        v = list(struct.unpack("<16Q", block))
        sk_f = self._subkey(self.rounds // 4)
        for i in range(16):
            v[i] = (v[i] - sk_f[i]) & _MASK64
        for d in range(self.rounds - 1, -1, -1):
            v = [v[_INV_PERM_1024[i]] for i in range(16)]
            rots = _ROT_1024[d & 7]
            for j in range(8):
                a, b = v[2 * j], v[2 * j + 1]
                b = _ror64(b ^ a, rots[j])
                a = (a - b) & _MASK64
                v[2 * j], v[2 * j + 1] = a, b
            if d % 4 == 0:
                sk = self._subkey(d // 4)
                for i in range(16):
                    v[i] = (v[i] - sk[i]) & _MASK64
        return struct.pack("<16Q", *v)

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 128]) for i in range(0, len(raw), 128)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 128]) for i in range(0, len(raw), 128)).hex()
