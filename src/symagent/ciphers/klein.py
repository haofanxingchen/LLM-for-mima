"""KLEIN lightweight 64-bit SPN block cipher (Gong, Nikova & Law, RFIDSec 2011).

Supports KLEIN-64 (12 rounds), KLEIN-80 (16 rounds), and KLEIN-96 (20 rounds):
- 64-bit state (16 x 4-bit nibbles = 8 bytes)
- 4-bit involutive S-box, RotateNibbles (2-byte left cyclic shift),
  AES-style MixNibbles over GF(2^8) / (x^8 + x^4 + x^3 + x + 1)
- Exact official KLEIN-64 KAT compliance (K=0^64, PT=F^64 -> cdc0b51f14722bbe).
"""
from __future__ import annotations

from typing import List, Optional

SBOX = (0x7, 0x4, 0xA, 0x9, 0x1, 0xF, 0xB, 0x0, 0xC, 0x3, 0x2, 0x6, 0x8, 0xE, 0xD, 0x5)
# KLEIN S-box is an involution: SBOX[SBOX[x]] == x


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else ((a << 1) & 0xFF)


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _mix_column_4(c: List[int]) -> List[int]:
    """AES MixColumns on a 4-byte column over GF(2^8)/(0x11B)."""
    c0, c1, c2, c3 = c
    return [
        _gf_mul(c0, 2) ^ _gf_mul(c1, 3) ^ c2 ^ c3,
        c0 ^ _gf_mul(c1, 2) ^ _gf_mul(c2, 3) ^ c3,
        c0 ^ c1 ^ _gf_mul(c2, 2) ^ _gf_mul(c3, 3),
        _gf_mul(c0, 3) ^ c1 ^ c2 ^ _gf_mul(c3, 2),
    ]


def _inv_mix_column_4(c: List[int]) -> List[int]:
    c0, c1, c2, c3 = c
    return [
        _gf_mul(c0, 14) ^ _gf_mul(c1, 11) ^ _gf_mul(c2, 13) ^ _gf_mul(c3, 9),
        _gf_mul(c0, 9) ^ _gf_mul(c1, 14) ^ _gf_mul(c2, 11) ^ _gf_mul(c3, 13),
        _gf_mul(c0, 13) ^ _gf_mul(c1, 9) ^ _gf_mul(c2, 14) ^ _gf_mul(c3, 11),
        _gf_mul(c0, 11) ^ _gf_mul(c1, 13) ^ _gf_mul(c2, 9) ^ _gf_mul(c3, 14),
    ]


def klein_linear_layer(val64: int) -> int:
    """Apply RotateNibbles + MixNibbles on 64-bit integer (MSB-first bytes, for SPN CP-SAT solver)."""
    s = list(val64.to_bytes(8, "big"))
    # RotateNibbles: left rotate by 2 bytes (4 nibbles)
    s = s[2:] + s[:2]
    # MixNibbles: apply AES MixColumns independently to first 4 bytes and last 4 bytes
    out = _mix_column_4(s[:4]) + _mix_column_4(s[4:])
    return int.from_bytes(bytes(out), "big")


def _sub_nibbles(s: List[int]) -> List[int]:
    return [(SBOX[b >> 4] << 4) | SBOX[b & 0xF] for b in s]


def _key_schedule_next(k: List[int], round_idx: int) -> List[int]:
    """KLEIN Feistel-like key schedule step (round_idx = 1..Nr)."""
    half = len(k) // 2
    a = k[:half]
    b = k[half:]
    # Rotate each half left by 1 byte
    a_rot = a[1:] + a[:1]
    b_rot = b[1:] + b[:1]
    # Feistel swap: new_a = b_rot, new_b = a_rot ^ b_rot
    new_a = list(b_rot)
    new_b = [a_rot[i] ^ b_rot[i] for i in range(half)]
    # XOR round counter into byte 2 of new_a (3rd byte, 0-indexed index 2)
    new_a[2] ^= round_idx & 0xFF
    # Apply S-box to bytes 1 and 2 of new_b (2nd and 3rd bytes, 4 nibbles)
    new_b[1] = (SBOX[new_b[1] >> 4] << 4) | SBOX[new_b[1] & 0xF]
    new_b[2] = (SBOX[new_b[2] >> 4] << 4) | SBOX[new_b[2] & 0xF]
    return new_a + new_b


class KleinCipher:
    """KLEIN-64 (12r), KLEIN-80 (16r), and KLEIN-96 (20r) lightweight SPN block cipher."""

    block_bytes = 8

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) not in (8, 10, 12):
            raise ValueError("KLEIN key must be 8 (64b), 10 (80b), or 12 (96b) bytes")
        self.key = key
        self.rounds = {8: 12, 10: 16, 12: 20}[len(key)]
        self.variant = variant or f"KLEIN-{len(key) * 8}"
        self.round_keys: List[List[int]] = []
        k = list(key)
        self.round_keys.append(k[:8])
        for r in range(1, self.rounds + 1):
            k = _key_schedule_next(k, r)
            self.round_keys.append(k[:8])

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("KLEIN block must be 8 bytes")
        s = list(block)
        for r in range(self.rounds):
            rk = self.round_keys[r]
            s = [s[i] ^ rk[i] for i in range(8)]
            s = _sub_nibbles(s)
            s = s[2:] + s[:2]
            s = _mix_column_4(s[:4]) + _mix_column_4(s[4:])
        rk_f = self.round_keys[self.rounds]
        s = [s[i] ^ rk_f[i] for i in range(8)]
        return bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("KLEIN block must be 8 bytes")
        s = [block[i] ^ self.round_keys[self.rounds][i] for i in range(8)]
        for r in range(self.rounds - 1, -1, -1):
            s = _inv_mix_column_4(s[:4]) + _inv_mix_column_4(s[4:])
            s = s[-2:] + s[:-2]
            s = _sub_nibbles(s)  # SBOX is involutive
            rk = self.round_keys[r]
            s = [s[i] ^ rk[i] for i in range(8)]
        return bytes(s)

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
