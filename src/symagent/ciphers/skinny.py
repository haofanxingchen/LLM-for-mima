"""Reference implementation of the SKINNY block cipher family.

SKINNY is a family of tweakeable lightweight block ciphers.  The
implementation follows the CRYPTO 2016 specification and supports the
SKINNY-64/64, SKINNY-64/128, SKINNY-64/192, SKINNY-128/128 and
SKINNY-128/256 variants.
"""

from __future__ import annotations

from .base import BlockCipher

SBOX4 = [0xC, 0x6, 0x9, 0x0, 0x1, 0xA, 0x2, 0xB, 0x3, 0x8, 0x5, 0xD, 0x4, 0xE, 0x7, 0xF]
SBOX4_INV = [0] * 16
for _i, _value in enumerate(SBOX4):
    SBOX4_INV[_value] = _i

SBOX8 = [
    0x65, 0x4C, 0x6A, 0x42, 0x4B, 0x63, 0x43, 0x6B, 0x55, 0x75, 0x5A, 0x7A, 0x53, 0x73, 0x5B, 0x7B,
    0x35, 0x8C, 0x3A, 0x81, 0x89, 0x33, 0x80, 0x3B, 0x95, 0x25, 0x98, 0x2A, 0x90, 0x23, 0x99, 0x2B,
    0xE5, 0xCC, 0xE8, 0xC1, 0xC9, 0xE0, 0xC0, 0xE9, 0xD5, 0xF5, 0xD8, 0xF8, 0xD0, 0xF0, 0xD9, 0xF9,
    0xA5, 0x1C, 0xA8, 0x12, 0x1B, 0xA0, 0x13, 0xA9, 0x05, 0xB5, 0x0A, 0xB8, 0x03, 0xB0, 0x0B, 0xB9,
    0x32, 0x88, 0x3C, 0x85, 0x8D, 0x34, 0x84, 0x3D, 0x91, 0x22, 0x9C, 0x2C, 0x94, 0x24, 0x9D, 0x2D,
    0x62, 0x4A, 0x6C, 0x45, 0x4D, 0x64, 0x44, 0x6D, 0x52, 0x72, 0x5C, 0x7C, 0x54, 0x74, 0x5D, 0x7D,
    0xA1, 0x1A, 0xAC, 0x15, 0x1D, 0xA4, 0x14, 0xAD, 0x02, 0xB1, 0x0C, 0xBC, 0x04, 0xB4, 0x0D, 0xBD,
    0xE1, 0xC8, 0xEC, 0xC5, 0xCD, 0xE4, 0xC4, 0xED, 0xD1, 0xF1, 0xDC, 0xFC, 0xD4, 0xF4, 0xDD, 0xFD,
    0x36, 0x8E, 0x38, 0x82, 0x8B, 0x30, 0x83, 0x39, 0x96, 0x26, 0x9A, 0x28, 0x93, 0x20, 0x9B, 0x29,
    0x66, 0x4E, 0x68, 0x41, 0x49, 0x60, 0x40, 0x69, 0x56, 0x76, 0x58, 0x78, 0x50, 0x70, 0x59, 0x79,
    0xA6, 0x1E, 0xAA, 0x11, 0x19, 0xA3, 0x10, 0xAB, 0x06, 0xB6, 0x08, 0xBA, 0x00, 0xB3, 0x09, 0xBB,
    0xE6, 0xCE, 0xEA, 0xC2, 0xCB, 0xE3, 0xC3, 0xEB, 0xD6, 0xF6, 0xDA, 0xFA, 0xD3, 0xF3, 0xDB, 0xFB,
    0x31, 0x8A, 0x3E, 0x86, 0x8F, 0x37, 0x87, 0x3F, 0x92, 0x21, 0x9E, 0x2E, 0x97, 0x27, 0x9F, 0x2F,
    0x61, 0x48, 0x6E, 0x46, 0x4F, 0x67, 0x47, 0x6F, 0x51, 0x71, 0x5E, 0x7E, 0x57, 0x77, 0x5F, 0x7F,
    0xA2, 0x18, 0xAE, 0x16, 0x1F, 0xA7, 0x17, 0xAF, 0x01, 0xB2, 0x0E, 0xBE, 0x07, 0xB7, 0x0F, 0xBF,
    0xE2, 0xCA, 0xEE, 0xC6, 0xCF, 0xE7, 0xC7, 0xEF, 0xD2, 0xF2, 0xDE, 0xFE, 0xD7, 0xF7, 0xDF, 0xFF,
]
SBOX8_INV = [0] * 256
for _i, _value in enumerate(SBOX8):
    SBOX8_INV[_value] = _i

P = [0, 1, 2, 3, 7, 4, 5, 6, 10, 11, 8, 9, 13, 14, 15, 12]
P_INV = [0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14]
Q = [9, 15, 8, 13, 10, 14, 12, 11, 0, 1, 2, 3, 4, 5, 6, 7]

RC = [
    0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3E, 0x3D, 0x3B, 0x37, 0x2F, 0x1E, 0x3C, 0x39, 0x33, 0x27, 0x0E,
    0x1D, 0x3A, 0x35, 0x2B, 0x16, 0x2C, 0x18, 0x30, 0x21, 0x02, 0x05, 0x0B, 0x17, 0x2E, 0x1C, 0x38,
    0x31, 0x23, 0x06, 0x0D, 0x1B, 0x36, 0x2D, 0x1A, 0x34, 0x29, 0x12, 0x24, 0x08, 0x11, 0x22, 0x04,
    0x09, 0x13, 0x26, 0x0C, 0x19, 0x32, 0x25, 0x0A, 0x15, 0x2A, 0x14, 0x28, 0x10, 0x20,
]

_VARIANTS = {
    "SKINNY-64/64": (64, 32),
    "SKINNY-64/128": (64, 36),
    "SKINNY-64/192": (64, 40),
    "SKINNY-128/128": (128, 40),
    "SKINNY-128/256": (128, 48),
}


def _lfsr2_4(value: int) -> int:
    return ((value << 1) ^ ((value >> 3) & 1) ^ ((value >> 2) & 1)) & 0xF


def _lfsr3_4(value: int) -> int:
    return ((value >> 1) ^ (((value & 1) ^ ((value >> 3) & 1)) << 3)) & 0xF


def _lfsr2_8(value: int) -> int:
    return (((value << 1) & 0xFE) ^ (((value >> 7) & 1) ^ ((value >> 5) & 1))) & 0xFF


def _mix_columns(state: list[int]) -> None:
    for j in range(4):
        state[j + 4] ^= state[j + 8]
        state[j + 8] ^= state[j]
        state[j + 12] ^= state[j + 8]
        tmp = state[j + 12]
        state[j + 12] = state[j + 8]
        state[j + 8] = state[j + 4]
        state[j + 4] = state[j]
        state[j] = tmp


def _inv_mix_columns(state: list[int]) -> None:
    for j in range(4):
        tmp = state[j + 12]
        state[j + 12] = state[j]
        state[j] = state[j + 4]
        state[j + 4] = state[j + 8]
        state[j + 8] = tmp
        state[j + 12] ^= state[j + 8]
        state[j + 8] ^= state[j]
        state[j + 4] ^= state[j + 8]


class SkinnyCipher(BlockCipher):
    def __init__(self, key: bytes, variant: str = "SKINNY-64/128"):
        if variant not in _VARIANTS:
            raise ValueError(f"unknown SKINNY variant {variant}")
        block_bits, rounds = _VARIANTS[variant]
        self.variant = variant
        self.block_bytes = block_bits // 8
        self.key_bytes = rounds  # placeholder; replaced below
        self.rounds = rounds
        self.cell_bits = 4 if block_bits == 64 else 8
        self.z = len(key) * 8 // block_bits
        if self.z not in (1, 2, 3) or self.z * self.block_bytes != len(key):
            raise ValueError(f"{variant} key must be {self.z * self.block_bytes} bytes")
        self.key_bytes = len(key)
        self.tk = []
        if self.cell_bits == 4:
            cells = []
            for byte in key:
                cells.extend([byte >> 4, byte & 0xF])
        else:
            cells = list(key)
        size = self.block_bytes * (2 if self.cell_bits == 4 else 1)
        for part in range(self.z):
            self.tk.append(cells[part * size:(part + 1) * size])
        self.round_keys = [self._round_key()]
        for round_no in range(1, rounds):
            self._update_key()
            self.round_keys.append(self._round_key())

    def _round_key(self) -> list[int]:
        out = [0] * 8
        for i in range(8):
            value = self.tk[0][i]
            for part in self.tk[1:]:
                value ^= part[i]
            out[i] = value
        return out

    def _update_key(self) -> None:
        for part in range(self.z):
            self.tk[part] = [self.tk[part][Q[i]] for i in range(16)]
        lfsr2 = _lfsr2_4 if self.cell_bits == 4 else _lfsr2_8
        if self.z >= 2:
            for i in range(8):
                self.tk[1][i] = lfsr2(self.tk[1][i])
        if self.z == 3:
            for i in range(8):
                self.tk[2][i] = _lfsr3_4(self.tk[2][i])

    def _sub_cells(self, state: list[int], inverse: bool = False) -> None:
        table = SBOX4_INV if inverse else SBOX4
        if self.cell_bits == 8:
            table = SBOX8_INV if inverse else SBOX8
        for i in range(16):
            state[i] = table[state[i]]

    def _add_constants(self, state: list[int], round_no: int) -> None:
        state[0] ^= RC[round_no] & 0xF
        state[4] ^= (RC[round_no] >> 4) & 0x3
        state[8] ^= 0x2

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"{self.variant} block must be {self.block_bytes} bytes")
        if self.cell_bits == 4:
            state = []
            for byte in block:
                state.extend([byte >> 4, byte & 0xF])
        else:
            state = list(block)
        for round_no in range(self.rounds):
            self._sub_cells(state)
            self._add_constants(state, round_no)
            for i in range(8):
                state[i] ^= self.round_keys[round_no][i]
            temp = state[:]
            state = [temp[P[i]] for i in range(16)]
            _mix_columns(state)
        if self.cell_bits == 4:
            return bytes((state[i] << 4) | state[i + 1] for i in range(0, 16, 2))
        return bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"{self.variant} block must be {self.block_bytes} bytes")
        if self.cell_bits == 4:
            state = []
            for byte in block:
                state.extend([byte >> 4, byte & 0xF])
        else:
            state = list(block)
        for round_no in range(self.rounds - 1, -1, -1):
            _inv_mix_columns(state)
            temp = state[:]
            state = [temp[P_INV[i]] for i in range(16)]
            for i in range(8):
                state[i] ^= self.round_keys[round_no][i]
            self._add_constants(state, round_no)
            self._sub_cells(state, inverse=True)
        if self.cell_bits == 4:
            return bytes((state[i] << 4) | state[i + 1] for i in range(0, 16, 2))
        return bytes(state)
