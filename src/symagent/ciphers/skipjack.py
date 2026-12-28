"""Skipjack 64-bit block cipher reference implementation (NSA / NIST FIPS 185).

Historic origin of Impossible Differential Cryptanalysis (Biham, Biryukov & Shamir,
EUROCRYPT 1999: 31/32-round attack exploiting the asymmetric 8A-8B-8A-8B schedule):
- 64-bit block (4 x 16-bit words), 80-bit key (10 bytes), 32 rounds (8A, 8B, 8A, 8B)
- G-permutation: 4-round Feistel with fixed 256-byte F-table and cyclic key bytes.
"""
from __future__ import annotations

from typing import Optional

FTABLE = (
    0xA3, 0xD7, 0x09, 0x83, 0xF8, 0x48, 0xF6, 0xF4, 0xB3, 0x21, 0x15, 0x78, 0x99, 0xB1, 0xAF, 0xF9,
    0xE7, 0x2D, 0x4D, 0x8A, 0xCE, 0x4C, 0xCA, 0x2E, 0x52, 0x95, 0xD9, 0x1E, 0x4E, 0x38, 0x44, 0x28,
    0x0A, 0xDF, 0x02, 0xA0, 0x17, 0xF1, 0x60, 0x68, 0x12, 0xB7, 0x7A, 0xC3, 0xE9, 0xFA, 0x3D, 0x53,
    0x96, 0x84, 0x6B, 0xBA, 0xF2, 0x63, 0x9A, 0x19, 0x7C, 0xAE, 0xE5, 0xF5, 0xF7, 0x16, 0x6A, 0xA2,
    0x39, 0xB6, 0x7B, 0x0F, 0xC1, 0x93, 0x81, 0x1B, 0xEE, 0xB4, 0x1A, 0xEA, 0xD0, 0x91, 0x2F, 0xB8,
    0x55, 0xB9, 0xDA, 0x85, 0x3F, 0x41, 0xBF, 0xE0, 0x5A, 0x58, 0x80, 0x5F, 0x66, 0x0B, 0xD8, 0x90,
    0x35, 0xD5, 0xC0, 0xA7, 0x33, 0x06, 0x65, 0x69, 0x45, 0x00, 0x94, 0x56, 0x6D, 0x98, 0x9B, 0x76,
    0x97, 0xFC, 0xB2, 0xC2, 0xB0, 0xFE, 0xDB, 0x20, 0xE1, 0xEB, 0xD6, 0xE4, 0xDD, 0x47, 0x4A, 0x1D,
    0x42, 0xED, 0x9E, 0x6E, 0x49, 0x3C, 0xCD, 0x43, 0x27, 0xD2, 0x07, 0xD4, 0xDE, 0xC7, 0x67, 0x18,
    0x89, 0xCB, 0x30, 0x1F, 0x8D, 0xC6, 0x8F, 0xAA, 0xC8, 0x74, 0xDC, 0xC9, 0x5D, 0x5C, 0x31, 0xA4,
    0x70, 0x88, 0x61, 0x2C, 0x9F, 0x0D, 0x2B, 0x87, 0x50, 0x82, 0x54, 0x64, 0x26, 0x7D, 0x03, 0x40,
    0x34, 0x4B, 0x1C, 0x73, 0xD1, 0xC4, 0xFD, 0x3B, 0xCC, 0xFB, 0x7F, 0xAB, 0xE6, 0x3E, 0x5B, 0xA5,
    0xAD, 0x04, 0x23, 0x9C, 0x14, 0x51, 0x22, 0xF0, 0x29, 0x79, 0x71, 0x7E, 0xFF, 0x8C, 0x0E, 0xE2,
    0x0C, 0xEF, 0xBC, 0x72, 0x75, 0x6F, 0x37, 0xA1, 0xEC, 0xD3, 0x8E, 0x62, 0x8B, 0x86, 0x10, 0xE8,
    0x08, 0x77, 0x11, 0xBE, 0x92, 0x4F, 0x24, 0xC5, 0x32, 0x36, 0x9D, 0xCF, 0xF3, 0xA6, 0xBB, 0xAC,
    0x5E, 0x6C, 0xA9, 0x13, 0x57, 0x25, 0xB5, 0xE3, 0xBD, 0xA8, 0x3A, 0x01, 0x05, 0x59, 0x2A, 0x46,
)


class SkipjackCipher:
    """Skipjack 64-bit / 80-bit key / 32-round unbalanced Feistel block cipher."""

    block_bytes = 8
    key_bytes = 10

    def __init__(self, key: bytes, variant: Optional[str] = None, rounds: int = 32):
        if len(key) != 10:
            raise ValueError("Skipjack requires a 10-byte (80-bit) key")
        self.key = key
        self.variant = variant or "Skipjack"
        self.rounds = rounds

    def _g(self, w: int, step: int) -> int:
        k = self.key
        g1 = (w >> 8) & 0xFF
        g2 = w & 0xFF
        base = 4 * step
        g3 = FTABLE[g2 ^ k[base % 10]] ^ g1
        g4 = FTABLE[g3 ^ k[(base + 1) % 10]] ^ g2
        g5 = FTABLE[g4 ^ k[(base + 2) % 10]] ^ g3
        g6 = FTABLE[g5 ^ k[(base + 3) % 10]] ^ g4
        return (g5 << 8) | g6

    def _g_inv(self, w: int, step: int) -> int:
        k = self.key
        g5 = (w >> 8) & 0xFF
        g6 = w & 0xFF
        base = 4 * step
        g4 = FTABLE[g5 ^ k[(base + 3) % 10]] ^ g6
        g3 = FTABLE[g4 ^ k[(base + 2) % 10]] ^ g5
        g2 = FTABLE[g3 ^ k[(base + 1) % 10]] ^ g4
        g1 = FTABLE[g2 ^ k[base % 10]] ^ g3
        return (g1 << 8) | g2

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Skipjack block must be 8 bytes")
        w1 = int.from_bytes(block[0:2], "big")
        w2 = int.from_bytes(block[2:4], "big")
        w3 = int.from_bytes(block[4:6], "big")
        w4 = int.from_bytes(block[6:8], "big")
        for step in range(self.rounds):
            counter = step + 1
            is_rule_a = (step < 8) or (16 <= step < 24)
            if is_rule_a:
                gw = self._g(w1, step)
                w1, w2, w3, w4 = gw ^ w4 ^ counter, gw, w2, w3
            else:
                gw = self._g(w1, step)
                w1, w2, w3, w4 = w4, gw, w1 ^ w2 ^ counter, w3
        return (
            w1.to_bytes(2, "big")
            + w2.to_bytes(2, "big")
            + w3.to_bytes(2, "big")
            + w4.to_bytes(2, "big")
        )

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Skipjack block must be 8 bytes")
        w1 = int.from_bytes(block[0:2], "big")
        w2 = int.from_bytes(block[2:4], "big")
        w3 = int.from_bytes(block[4:6], "big")
        w4 = int.from_bytes(block[6:8], "big")
        for step in range(self.rounds - 1, -1, -1):
            counter = step + 1
            is_rule_a = (step < 8) or (16 <= step < 24)
            if is_rule_a:
                prev_w1 = self._g_inv(w2, step)
                prev_w4 = w1 ^ w2 ^ counter
                w1, w2, w3, w4 = prev_w1, w3, w4, prev_w4
            else:
                prev_w1 = self._g_inv(w2, step)
                prev_w2 = prev_w1 ^ w3 ^ counter
                w1, w2, w3, w4 = prev_w1, prev_w2, w4, w1
        return (
            w1.to_bytes(2, "big")
            + w2.to_bytes(2, "big")
            + w3.to_bytes(2, "big")
            + w4.to_bytes(2, "big")
        )

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
