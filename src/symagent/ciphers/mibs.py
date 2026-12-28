"""MIBS-64/80 (Izadi-Sadeghiyan-Sadeghian-Khanooki CANS 2009) Lightweight Feistel Cipher.

64-bit block, 64/80-bit key, 32-round balanced Feistel network with an optimal
4-bit S-box S = [4,15,3,8,13,10,12,0,11,5,7,14,2,6,1,9], 8-nibble linear mixing
layer (branch number 4), and nibble permutation P = [2,0,3,6,7,4,5,1].
"""

from __future__ import annotations

from typing import List


SBOX = (4, 15, 3, 8, 13, 10, 12, 0, 11, 5, 7, 14, 2, 6, 1, 9)
P_LAYER = (2, 0, 3, 6, 7, 4, 5, 1)


def _mibs_f(x32: int, rk32: int) -> int:
    # 1. AddRoundKey + 8 parallel 4-bit S-boxes (nibble 7 = MSB .. nibble 0 = LSB)
    v = (x32 ^ rk32) & 0xFFFFFFFF
    y = [SBOX[(v >> (4 * i)) & 0xF] for i in range(8)]
    # 2. MIBS Mixing Layer (CANS 2009 Fig. 3): 8-nibble invertible XOR matrix (BN = 4)
    y0, y1, y2, y3, y4, y5, y6, y7 = y
    m = [
        y1 ^ y2 ^ y3 ^ y4 ^ y5 ^ y6,
        y0 ^ y2 ^ y3 ^ y5 ^ y6 ^ y7,
        y0 ^ y1 ^ y3 ^ y4 ^ y6 ^ y7,
        y0 ^ y1 ^ y2 ^ y4 ^ y5 ^ y7,
        y0 ^ y1 ^ y3 ^ y4 ^ y5,
        y0 ^ y1 ^ y2 ^ y5 ^ y6,
        y1 ^ y2 ^ y3 ^ y6 ^ y7,
        y0 ^ y2 ^ y3 ^ y4 ^ y7,
    ]
    # 3. Nibble Permutation Layer P
    out = 0
    for idx in range(8):
        out |= (m[P_LAYER[idx]] & 0xF) << (4 * idx)
    return out


def _key_schedule_80(key: bytes, rounds: int = 32) -> List[int]:
    if len(key) not in (8, 10):
        raise ValueError("MIBS requires 64-bit (8B) or 80-bit (10B) key")
    if len(key) == 10:
        state = int.from_bytes(key, "big")
        mask = (1 << 80) - 1
        rks: List[int] = []
        for r in range(1, rounds + 1):
            # Rotate right by 19 bits
            state = ((state >> 19) | (state << (80 - 19))) & mask
            # Apply S-box to top 2 nibbles (bits 79..76 and 75..72)
            n1 = SBOX[(state >> 76) & 0xF]
            n2 = SBOX[(state >> 72) & 0xF]
            state = (state & ((1 << 72) - 1)) | (n1 << 76) | (n2 << 72)
            # XOR 5-bit round counter into bits 18..14
            state ^= (r & 0x1F) << 14
            rks.append((state >> 48) & 0xFFFFFFFF)
        return rks
    # MIBS-64 key schedule
    state = int.from_bytes(key, "big")
    mask = (1 << 64) - 1
    rks = []
    for r in range(1, rounds + 1):
        state = ((state >> 15) | (state << (64 - 15))) & mask
        n1 = SBOX[(state >> 60) & 0xF]
        state = (state & ((1 << 60) - 1)) | (n1 << 60)
        state ^= (r & 0x1F) << 11
        rks.append((state >> 32) & 0xFFFFFFFF)
    return rks


def mibs_encrypt_block(key: bytes, pt: bytes, *, rounds: int = 32) -> bytes:
    if len(pt) != 8:
        raise ValueError("MIBS block size is 8 bytes")
    rks = _key_schedule_80(key, rounds)
    val = int.from_bytes(pt, "big")
    l_half, r_half = (val >> 32) & 0xFFFFFFFF, val & 0xFFFFFFFF
    for rk in rks:
        l_half, r_half = r_half ^ _mibs_f(l_half, rk), l_half
    return ((l_half << 32) | r_half).to_bytes(8, "big")


def mibs_decrypt_block(key: bytes, ct: bytes, *, rounds: int = 32) -> bytes:
    if len(ct) != 8:
        raise ValueError("MIBS block size is 8 bytes")
    rks = _key_schedule_80(key, rounds)
    val = int.from_bytes(ct, "big")
    l_half, r_half = (val >> 32) & 0xFFFFFFFF, val & 0xFFFFFFFF
    for rk in reversed(rks):
        l_half, r_half = r_half, l_half ^ _mibs_f(r_half, rk)
    return ((l_half << 32) | r_half).to_bytes(8, "big")


class MibsCipher:
    name = "MIBS"

    def __init__(self, key: bytes, *, variant: str = "MIBS-64/80", rounds: int = 32):
        self.key = bytes(key)
        self.variant = variant
        self.rounds = int(rounds)

    def encrypt_block(self, pt: bytes) -> bytes:
        return mibs_encrypt_block(self.key, pt, rounds=self.rounds)

    def decrypt_block(self, ct: bytes) -> bytes:
        return mibs_decrypt_block(self.key, ct, rounds=self.rounds)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
