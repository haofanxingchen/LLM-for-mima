"""Threefish-256 & Threefish-512 tweakable ARX block ciphers (Ferguson et al., Skein v1.3 / SHA-3 Finalist).

Pure 64-bit ARX tweakable block cipher powering Skein (72 rounds, 128-bit tweak):
- Threefish-256: 256-bit block & key (4 x uint64), 72 rounds
- Threefish-512: 512-bit block & key (8 x uint64), 72 rounds
- Exact Skein v1.3 rotation constants, word permutations, and invertible decryption.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

MASK64 = 0xFFFFFFFFFFFFFFFF
_C240 = 0x1BD11BDAA9FC1A22

_ROT_256 = (
    (14, 16), (52, 57), (23, 40), (5, 37),
    (25, 33), (46, 12), (58, 22), (32, 32),
)
_PERM_256 = (0, 3, 2, 1)
_INV_PERM_256 = (0, 3, 2, 1)

_ROT_512 = (
    (46, 36, 19, 37), (33, 27, 14, 42), (17, 49, 36, 39), (44, 9, 54, 56),
    (39, 30, 34, 24), (13, 50, 10, 17), (25, 29, 39, 43), (8, 35, 56, 22),
)
_PERM_512 = (2, 1, 4, 7, 6, 5, 0, 3)
_INV_PERM_512 = tuple(_PERM_512.index(i) for i in range(8))


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64


def _ror64(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & MASK64


class ThreefishCipher:
    """Threefish-256 & Threefish-512 72-round ARX tweakable block ciphers."""

    def __init__(self, key: bytes, tweak: bytes = bytes(16), variant: Optional[str] = None, rounds: int = 72):
        if len(key) not in (32, 64):
            raise ValueError("Threefish requires a 32-byte (256b) or 64-byte (512b) key")
        self.key = key
        self.nw = len(key) // 8
        self.block_bytes = len(key)
        self.rounds = rounds
        self.variant = variant or f"Threefish-{len(key) * 8}"
        t_bytes = tweak if len(tweak) == 16 else (tweak + bytes(16))[:16]
        t0, t1 = struct.unpack("<2Q", t_bytes)
        self.ts = [t0, t1, t0 ^ t1]
        kw = list(struct.unpack(f"<{self.nw}Q", key))
        kn = _C240
        for w in kw:
            kn ^= w
        self.ks = kw + [kn]
        self._rot = _ROT_256 if self.nw == 4 else _ROT_512
        self._perm = _PERM_256 if self.nw == 4 else _PERM_512
        self._inv_perm = _INV_PERM_256 if self.nw == 4 else _INV_PERM_512

    def _subkey(self, s: int) -> List[int]:
        nw = self.nw
        sk = [self.ks[(s + i) % (nw + 1)] for i in range(nw)]
        sk[nw - 3] = (sk[nw - 3] + self.ts[s % 3]) & MASK64
        sk[nw - 2] = (sk[nw - 2] + self.ts[(s + 1) % 3]) & MASK64
        sk[nw - 1] = (sk[nw - 1] + s) & MASK64
        return sk

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"{self.variant} block must be {self.block_bytes} bytes")
        v = list(struct.unpack(f"<{self.nw}Q", block))
        half = self.nw // 2
        for d in range(self.rounds):
            if d % 4 == 0:
                sk = self._subkey(d // 4)
                for i in range(self.nw):
                    v[i] = (v[i] + sk[i]) & MASK64
            rots = self._rot[d & 7]
            for j in range(half):
                a, b = v[2 * j], v[2 * j + 1]
                a = (a + b) & MASK64
                b = _rol64(b, rots[j]) ^ a
                v[2 * j], v[2 * j + 1] = a, b
            v = [v[self._perm[i]] for i in range(self.nw)]
        sk_f = self._subkey(self.rounds // 4)
        for i in range(self.nw):
            v[i] = (v[i] + sk_f[i]) & MASK64
        return struct.pack(f"<{self.nw}Q", *v)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"{self.variant} block must be {self.block_bytes} bytes")
        v = list(struct.unpack(f"<{self.nw}Q", block))
        half = self.nw // 2
        sk_f = self._subkey(self.rounds // 4)
        for i in range(self.nw):
            v[i] = (v[i] - sk_f[i]) & MASK64
        for d in range(self.rounds - 1, -1, -1):
            v = [v[self._inv_perm[i]] for i in range(self.nw)]
            rots = self._rot[d & 7]
            for j in range(half):
                a, b = v[2 * j], v[2 * j + 1]
                b = _ror64(b ^ a, rots[j])
                a = (a - b) & MASK64
                v[2 * j], v[2 * j + 1] = a, b
            if d % 4 == 0:
                sk = self._subkey(d // 4)
                for i in range(self.nw):
                    v[i] = (v[i] - sk[i]) & MASK64
        return struct.pack(f"<{self.nw}Q", *v)

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        bs = self.block_bytes
        return b"".join(self.encrypt_block(raw[i : i + bs]) for i in range(0, len(raw), bs)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        bs = self.block_bytes
        return b"".join(self.decrypt_block(raw[i : i + bs]) for i in range(0, len(raw), bs)).hex()
