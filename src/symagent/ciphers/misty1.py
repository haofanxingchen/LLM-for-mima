"""MISTY1 block cipher reference implementation (RFC 2994 / ISO/IEC 18033-3).

Designed by Mitsuru Matsui (Mitsubishi Electric, FSE 1997):
- 64-bit block, 128-bit key, 8 rounds (with FL layers on odd/final rounds)
- Nested Feistel functions FO -> FI using APN 7-bit S7 (degree 3) and 9-bit S9 (degree 2)
- Famous for Yosuke Todo's CRYPTO 2015 Best Paper full 8-round integral attack via
  division property.
"""
from __future__ import annotations

from typing import List, Optional, Tuple


def _build_s7() -> Tuple[int, ...]:
    table = []
    for x in range(128):
        x0 = x & 1
        x1 = (x >> 1) & 1
        x2 = (x >> 2) & 1
        x3 = (x >> 3) & 1
        x4 = (x >> 4) & 1
        x5 = (x >> 5) & 1
        x6 = (x >> 6) & 1
        y0 = x0 ^ (x1 & x3) ^ (x0 & x3 & x4) ^ (x1 & x5) ^ (x0 & x2 & x5) ^ (x4 & x5) ^ (x0 & x1 & x6) ^ (x2 & x6) ^ (x0 & x5 & x6) ^ (x3 & x5 & x6) ^ 1
        y1 = (x0 & x2) ^ (x0 & x4) ^ (x3 & x4) ^ (x1 & x5) ^ (x2 & x4 & x5) ^ x6 ^ (x0 & x6) ^ (x3 & x6) ^ (x2 & x3 & x6) ^ (x1 & x4 & x6) ^ (x0 & x5 & x6) ^ 1
        y2 = x4 ^ (x1 & x4) ^ (x0 & x1 & x4) ^ (x0 & x5) ^ (x0 & x4 & x5) ^ (x3 & x4 & x5) ^ (x1 & x2) ^ (x0 & x2 & x3) ^ (x1 & x6) ^ (x0 & x3 & x6) ^ (x3 & x6) ^ (x4 & x6) ^ (x2 & x4 & x6)
        y3 = x0 ^ x1 ^ (x0 & x3) ^ (x0 & x1 & x2) ^ (x2 & x4) ^ (x1 & x4 & x5) ^ (x2 & x6) ^ (x1 & x3 & x6) ^ (x0 & x4 & x6) ^ (x5 & x6) ^ 1
        y4 = x5 ^ (x2 & x3) ^ (x0 & x4) ^ (x1 & x3 & x4) ^ (x2 & x5) ^ (x1 & x2 & x5) ^ (x0 & x3 & x5) ^ (x1 & x6) ^ (x1 & x5 & x6) ^ (x4 & x5 & x6) ^ 1
        y5 = x0 ^ x1 ^ x2 ^ (x0 & x3) ^ (x0 & x5) ^ (x0 & x6) ^ (x1 & x4) ^ (x3 & x5) ^ (x0 & x1 & x2) ^ (x0 & x1 & x5) ^ (x0 & x2 & x4) ^ (x1 & x2 & x3) ^ (x2 & x5 & x6)
        y6 = x3 ^ (x0 & x1) ^ (x0 & x3) ^ (x0 & x5) ^ (x1 & x6) ^ (x2 & x5) ^ (x3 & x5) ^ (x4 & x6) ^ (x2 & x3 & x4) ^ (x1 & x2 & x6) ^ (x0 & x3 & x6) ^ (x1 & x3 & x5) ^ (x2 & x5 & x6)
        y = y0 | (y1 << 1) | (y2 << 2) | (y3 << 3) | (y4 << 4) | (y5 << 5) | (y6 << 6)
        table.append(y)
    return tuple(table)


def _build_s9() -> Tuple[int, ...]:
    table = []
    for x in range(512):
        x0 = x & 1
        x1 = (x >> 1) & 1
        x2 = (x >> 2) & 1
        x3 = (x >> 3) & 1
        x4 = (x >> 4) & 1
        x5 = (x >> 5) & 1
        x6 = (x >> 6) & 1
        x7 = (x >> 7) & 1
        x8 = (x >> 8) & 1
        y0 = (x0 & x4) ^ (x0 & x5) ^ (x1 & x5) ^ (x1 & x6) ^ (x2 & x6) ^ (x2 & x7) ^ (x3 & x7) ^ (x3 & x8) ^ (x4 & x8) ^ 1
        y1 = (x0 & x2) ^ x3 ^ (x1 & x3) ^ (x2 & x3) ^ (x3 & x4) ^ (x4 & x5) ^ (x0 & x6) ^ (x2 & x6) ^ x7 ^ (x0 & x8) ^ (x3 & x8) ^ (x5 & x8) ^ 1
        y2 = (x0 & x1) ^ (x1 & x3) ^ x4 ^ (x0 & x4) ^ (x2 & x4) ^ (x3 & x4) ^ (x4 & x5) ^ (x0 & x6) ^ (x5 & x6) ^ (x1 & x7) ^ (x3 & x7) ^ x8
        y3 = x0 ^ (x1 & x2) ^ (x2 & x4) ^ x5 ^ (x1 & x5) ^ (x3 & x5) ^ (x4 & x5) ^ (x5 & x6) ^ (x1 & x7) ^ (x6 & x7) ^ (x2 & x8) ^ (x4 & x8)
        y4 = x1 ^ (x0 & x3) ^ (x2 & x3) ^ (x0 & x5) ^ (x3 & x5) ^ x6 ^ (x2 & x6) ^ (x4 & x6) ^ (x5 & x6) ^ (x6 & x7) ^ (x2 & x8) ^ (x7 & x8)
        y5 = x2 ^ (x0 & x3) ^ (x1 & x4) ^ (x3 & x4) ^ (x1 & x6) ^ (x4 & x6) ^ x7 ^ (x3 & x7) ^ (x5 & x7) ^ (x6 & x7) ^ (x0 & x8) ^ (x7 & x8)
        y6 = (x0 & x1) ^ x3 ^ (x1 & x4) ^ (x2 & x5) ^ (x4 & x5) ^ (x2 & x7) ^ (x5 & x7) ^ x8 ^ (x0 & x8) ^ (x4 & x8) ^ (x6 & x8) ^ (x7 & x8) ^ 1
        y7 = x1 ^ (x0 & x1) ^ (x1 & x2) ^ (x2 & x3) ^ (x0 & x4) ^ x5 ^ (x1 & x6) ^ (x3 & x6) ^ (x0 & x7) ^ (x4 & x7) ^ (x6 & x7) ^ (x1 & x8) ^ 1
        y8 = x0 ^ (x0 & x1) ^ (x1 & x2) ^ x4 ^ (x0 & x5) ^ (x2 & x5) ^ (x3 & x6) ^ (x5 & x6) ^ (x0 & x7) ^ (x0 & x8) ^ (x3 & x8) ^ (x6 & x8) ^ 1
        y = y0 | (y1 << 1) | (y2 << 2) | (y3 << 3) | (y4 << 4) | (y5 << 5) | (y6 << 6) | (y7 << 7) | (y8 << 8)
        table.append(y)
    return tuple(table)


S7 = _build_s7()
S9 = _build_s9()


def _fi(fi_in: int, fi_key: int) -> int:
    d9 = (fi_in >> 7) & 0x1FF
    d7 = fi_in & 0x7F
    d9 = S9[d9] ^ d7
    d7 = S7[d7] ^ (d9 & 0x7F)
    d7 ^= (fi_key >> 9) & 0x7F
    d9 ^= fi_key & 0x1FF
    d9 = S9[d9] ^ d7
    return ((d7 & 0x7F) << 9) | (d9 & 0x1FF)


def _fl(fl_in: int, kl0: int, kl1: int) -> int:
    d0 = (fl_in >> 16) & 0xFFFF
    d1 = fl_in & 0xFFFF
    d1 ^= d0 & kl0
    d0 ^= d1 | kl1
    return ((d0 & 0xFFFF) << 16) | (d1 & 0xFFFF)


def _fl_inv(fl_in: int, kl0: int, kl1: int) -> int:
    d0 = (fl_in >> 16) & 0xFFFF
    d1 = fl_in & 0xFFFF
    d0 ^= d1 | kl1
    d1 ^= d0 & kl0
    return ((d0 & 0xFFFF) << 16) | (d1 & 0xFFFF)


class Misty1Cipher:
    """MISTY1 64-bit block cipher (RFC 2994 / ISO 18033-3, 128-bit key, 8 rounds)."""

    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, variant: Optional[str] = None, rounds: int = 8):
        if len(key) != 16:
            raise ValueError("MISTY1 requires a 16-byte (128-bit) key")
        self.key = key
        self.variant = variant or "MISTY1"
        self.rounds = rounds
        # K_1 .. K_8 (0-indexed: k[0]..k[7])
        k = [int.from_bytes(key[2 * i : 2 * i + 2], "big") for i in range(8)]
        kp = [_fi(k[i], k[(i + 1) % 8]) for i in range(8)]
        self.ko: List[Tuple[int, int, int, int]] = []
        self.ki: List[Tuple[int, int, int]] = []
        self.kl: List[Tuple[int, int]] = []
        for i in range(10):
            self.ko.append((k[i % 8], k[(i + 2) % 8], k[(i + 7) % 8], k[(i + 4) % 8]))
            self.ki.append((kp[(i + 5) % 8], kp[(i + 1) % 8], kp[(i + 3) % 8]))
            if (i % 2) == 0:  # 1-indexed odd (1, 3, 5, 7, 9) -> i = 0, 2, 4, 6, 8
                self.kl.append((k[(i // 2) % 8], kp[((i // 2) + 6) % 8]))
            else:  # 1-indexed even (2, 4, 6, 8, 10) -> i = 1, 3, 5, 7, 9
                self.kl.append((kp[(((i + 1) // 2) + 1) % 8], k[(((i + 1) // 2) + 3) % 8]))

    def _fo(self, fo_in: int, idx: int) -> int:
        t0 = (fo_in >> 16) & 0xFFFF
        t1 = fo_in & 0xFFFF
        ko = self.ko[idx]
        ki = self.ki[idx]
        t0 ^= ko[0]
        t0 = _fi(t0, ki[0])
        t0 ^= t1
        t1 ^= ko[1]
        t1 = _fi(t1, ki[1])
        t1 ^= t0
        t0 ^= ko[2]
        t0 = _fi(t0, ki[2])
        t0 ^= t1
        t1 ^= ko[3]
        return ((t1 & 0xFFFF) << 16) | (t0 & 0xFFFF)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("MISTY1 block must be 8 bytes")
        d0 = int.from_bytes(block[:4], "big")
        d1 = int.from_bytes(block[4:], "big")
        for r in range(self.rounds):
            if r % 2 == 0:
                d0 = _fl(d0, *self.kl[r])
                d1 = _fl(d1, *self.kl[r + 1])
                d1 ^= self._fo(d0, r)
            else:
                d0 ^= self._fo(d1, r)
        # Final FL layer (FL9, FL10 -> indices 8, 9 for 8-round standard)
        if self.rounds % 2 == 0:
            d0 = _fl(d0, *self.kl[self.rounds])
            d1 = _fl(d1, *self.kl[self.rounds + 1])
        return d1.to_bytes(4, "big") + d0.to_bytes(4, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("MISTY1 block must be 8 bytes")
        d1 = int.from_bytes(block[:4], "big")
        d0 = int.from_bytes(block[4:], "big")
        if self.rounds % 2 == 0:
            d0 = _fl_inv(d0, *self.kl[self.rounds])
            d1 = _fl_inv(d1, *self.kl[self.rounds + 1])
        for r in range(self.rounds - 1, -1, -1):
            if r % 2 == 1:
                d0 ^= self._fo(d1, r)
            else:
                d1 ^= self._fo(d0, r)
                d0 = _fl_inv(d0, *self.kl[r])
                d1 = _fl_inv(d1, *self.kl[r + 1])
        return d0.to_bytes(4, "big") + d1.to_bytes(4, "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
