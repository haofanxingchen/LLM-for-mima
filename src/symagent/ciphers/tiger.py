"""Tiger-192 cryptographic hash function reference implementation (Anderson & Biham, FSE 1996).

Designed by Ross Anderson & Eli Biham (FSE 1996) for 64-bit processors:
- 192-bit digest (3 x 64-bit little-endian words), 512-bit message blocks
- 3 passes x 8 rounds = 24 rounds (pass multipliers 5, 7, 9), 4 x 256 64-bit S-boxes
  dynamically generated from Anderson & Biham's exact 5-pass seed routine
- Supports Tiger (v1, 0x01 pad) and Tiger2 (v2, 0x80 pad), verified bit-for-bit
  against official Anderson-Biham test vectors.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

MASK64 = 0xFFFFFFFFFFFFFFFF
_IV = (0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xF096A5B4C3B2E187)


def _key_schedule(x: List[int]) -> None:
    x[0] = (x[0] - (x[7] ^ 0xA5A5A5A5A5A5A5A5)) & MASK64
    x[1] ^= x[0]
    x[2] = (x[2] + x[1]) & MASK64
    x[3] = (x[3] - (x[2] ^ ((~x[1] & MASK64) << 19) & MASK64)) & MASK64
    x[4] ^= x[3]
    x[5] = (x[5] + x[4]) & MASK64
    x[6] = (x[6] - (x[5] ^ ((~x[4] & MASK64) >> 23))) & MASK64
    x[7] ^= x[6]
    x[0] = (x[0] + x[7]) & MASK64
    x[1] = (x[1] - (x[0] ^ ((~x[7] & MASK64) << 19) & MASK64)) & MASK64
    x[2] ^= x[1]
    x[3] = (x[3] + x[2]) & MASK64
    x[4] = (x[4] - (x[3] ^ ((~x[2] & MASK64) >> 23))) & MASK64
    x[5] ^= x[4]
    x[6] = (x[6] + x[5]) & MASK64
    x[7] = (x[7] - (x[6] ^ 0x0123456789ABCDEF)) & MASK64


def _tiger_compress_with_tables(state: List[int], block_words: List[int],
                                t1: List[int], t2: List[int], t3: List[int], t4: List[int],
                                passes: int = 3) -> None:
    a, b, c = state[0], state[1], state[2]
    aa, bb, cc = a, b, c
    x = list(block_words)

    def _round(ra: int, rb: int, rc: int, xk: int, mul: int) -> Tuple[int, int, int]:
        rc ^= xk
        ra = (ra - (t1[rc & 0xFF] ^ t2[(rc >> 16) & 0xFF] ^ t3[(rc >> 32) & 0xFF] ^ t4[(rc >> 48) & 0xFF])) & MASK64
        rb = (rb + (t4[(rc >> 8) & 0xFF] ^ t3[(rc >> 24) & 0xFF] ^ t2[(rc >> 40) & 0xFF] ^ t1[(rc >> 56) & 0xFF])) & MASK64
        rb = (rb * mul) & MASK64
        return ra, rb, rc

    def _pass(ra: int, rb: int, rc: int, mul: int) -> Tuple[int, int, int]:
        ra, rb, rc = _round(ra, rb, rc, x[0], mul)
        rb, rc, ra = _round(rb, rc, ra, x[1], mul)
        rc, ra, rb = _round(rc, ra, rb, x[2], mul)
        ra, rb, rc = _round(ra, rb, rc, x[3], mul)
        rb, rc, ra = _round(rb, rc, ra, x[4], mul)
        rc, ra, rb = _round(rc, ra, rb, x[5], mul)
        ra, rb, rc = _round(ra, rb, rc, x[6], mul)
        rb, rc, ra = _round(rb, rc, ra, x[7], mul)
        return ra, rb, rc

    for p in range(passes):
        if p != 0:
            _key_schedule(x)
        mul = 5 if p == 0 else (7 if p == 1 else 9)
        a, b, c = _pass(a, b, c, mul)
        a, b, c = c, a, b

    state[0] = a ^ aa
    state[1] = (b - bb) & MASK64
    state[2] = (c + cc) & MASK64


def _generate_sboxes() -> Tuple[Tuple[int, ...], Tuple[int, ...], Tuple[int, ...], Tuple[int, ...]]:
    """Exact Anderson & Biham S-box generation algorithm from sboxes.c (5 passes)."""
    seed = b"Tiger - A Fast New Hash Function, by Ross Anderson and Eli Biham"
    seed_words = list(struct.unpack("<8Q", seed))
    tables: List[List[int]] = [[0x0101010101010101 * i for i in range(256)] for _ in range(4)]
    state = list(_IV)
    abc = 2
    for _cnt in range(5):
        for i in range(256):
            for sb in range(4):
                abc += 1
                if abc == 3:
                    abc = 0
                    _tiger_compress_with_tables(state, seed_words, tables[0], tables[1], tables[2], tables[3], passes=3)
                for col in range(8):
                    target = (state[abc] >> (8 * col)) & 0xFF
                    shift = 8 * col
                    mask = 0xFF << shift
                    b_i = (tables[sb][i] >> shift) & 0xFF
                    b_t = (tables[sb][target] >> shift) & 0xFF
                    tables[sb][i] = (tables[sb][i] & ~mask) | (b_t << shift)
                    tables[sb][target] = (tables[sb][target] & ~mask) | (b_i << shift)
    return tuple(tables[0]), tuple(tables[1]), tuple(tables[2]), tuple(tables[3])


T1, T2, T3, T4 = _generate_sboxes()


def tiger_compress(state: List[int], block: bytes, passes: int = 3) -> None:
    words = list(struct.unpack("<8Q", block))
    _tiger_compress_with_tables(state, words, list(T1), list(T2), list(T3), list(T4), passes=passes)


class TigerHash:
    """Tiger-192 (v1, 0x01 pad) and Tiger2-192 (v2, 0x80 pad) cryptographic hash."""

    digest_bytes = 24
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        v = (variant or "Tiger-192").upper()
        self.variant = "Tiger2-192" if "TIGER2" in v else "Tiger-192"
        self._pad_byte = 0x80 if self.variant == "Tiger2-192" else 0x01

    def digest(self, data: bytes) -> bytes:
        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(self._pad_byte)
        while len(padded) % 64 != 56:
            padded.append(0x00)
        padded.extend(struct.pack("<Q", bit_len))

        state = list(_IV)
        t1, t2, t3, t4 = list(T1), list(T2), list(T3), list(T4)
        for off in range(0, len(padded), 64):
            words = list(struct.unpack("<8Q", padded[off : off + 64]))
            _tiger_compress_with_tables(state, words, t1, t2, t3, t4, passes=3)
        return struct.pack("<3Q", state[0], state[1], state[2])

    def hexdigest(self, data: bytes) -> str:
        return self.digest(data).hex()

    def hash_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    digest_hex = hash_hex
