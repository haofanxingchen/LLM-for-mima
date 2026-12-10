"""Reference implementation of RECTANGLE-80 and RECTANGLE-128.

RECTANGLE is a 64-bit bit-slice SPN with 80/128-bit keys and 25 rounds.
The implementation follows the paper's 4x16 state representation and Table 10
test vectors.
"""

from __future__ import annotations

from .base import BlockCipher

SBOX = [0x6, 0x5, 0xC, 0xA, 0x1, 0xE, 0x7, 0x9, 0xB, 0x0, 0x3, 0xD, 0x8, 0xF, 0x4, 0x2]
SBOX_INV = [0] * 16
for _i, _v in enumerate(SBOX):
    SBOX_INV[_v] = _i

RC = [
    0x01, 0x02, 0x04, 0x09, 0x12, 0x05, 0x0B, 0x16, 0x0C, 0x19, 0x13, 0x07,
    0x0F, 0x1F, 0x1E, 0x1C, 0x18, 0x11, 0x03, 0x06, 0x0D, 0x1B, 0x17, 0x0E, 0x1D,
]


def _rot(x: int, n: int, bits: int) -> int:
    n %= bits
    mask = (1 << bits) - 1
    return ((x << n) | (x >> (bits - n))) & mask


def _sub_column(state: list[int]) -> list[int]:
    out = [0, 0, 0, 0]
    for j in range(16):
        col = sum(((state[b] >> j) & 1) << b for b in range(4))
        value = SBOX[col]
        for b in range(4):
            if (value >> b) & 1:
                out[b] |= 1 << j
    return out


def _sub_column_inv(state: list[int]) -> list[int]:
    out = [0, 0, 0, 0]
    for j in range(16):
        col = sum(((state[b] >> j) & 1) << b for b in range(4))
        value = SBOX_INV[col]
        for b in range(4):
            if (value >> b) & 1:
                out[b] |= 1 << j
    return out


def _shift_row(state: list[int]) -> list[int]:
    return [_rot(state[0], 0, 16), _rot(state[1], 1, 16),
            _rot(state[2], 12, 16), _rot(state[3], 13, 16)]


def _shift_row_inv(state: list[int]) -> list[int]:
    return [_rot(state[0], 0, 16), _rot(state[1], 15, 16),
            _rot(state[2], 4, 16), _rot(state[3], 3, 16)]


def _sbox_columns(rows: list[int], columns: int) -> list[int]:
    rows = list(rows)
    for j in range(columns):
        col = sum(((rows[b] >> j) & 1) << b for b in range(4))
        value = SBOX[col]
        for b in range(4):
            if (value >> b) & 1:
                rows[b] |= 1 << j
            else:
                rows[b] &= ~(1 << j)
    return rows


def _schedule80(key: int) -> list[list[int]]:
    rows = [(key >> (16 * i)) & 0xFFFF for i in range(5)]
    subkeys = []
    for r in range(25):
        subkeys.append(rows[:4])
        rows = _sbox_columns(rows, 4)
        r0, r1, r2, r3, r4 = rows
        rows = [_rot(r0, 8, 16) ^ r1, r2, r3, _rot(r3, 12, 16) ^ r4, r0]
        rows[0] ^= RC[r]
    subkeys.append(rows[:4])
    return subkeys


def _schedule128(key: int) -> list[list[int]]:
    rows = [(key >> (32 * i)) & 0xFFFFFFFF for i in range(4)]
    subkeys = []
    for r in range(25):
        subkeys.append([row & 0xFFFF for row in rows])
        rows = _sbox_columns(rows, 8)
        r0, r1, r2, r3 = rows
        rows = [_rot(r0, 8, 32) ^ r1, r2, _rot(r2, 16, 32) ^ r3, r0]
        rows[0] ^= RC[r]
    subkeys.append([row & 0xFFFF for row in rows])
    return subkeys


def _int_to_state(value: int) -> list[int]:
    return [(value >> (16 * (3 - i))) & 0xFFFF for i in range(4)]


def _state_to_int(state: list[int]) -> int:
    return sum(state[i] << (16 * (3 - i)) for i in range(4))


def _encrypt(value: int, key: int, bits: int) -> int:
    subkeys = _schedule80(key) if bits == 80 else _schedule128(key)
    state = _int_to_state(value)
    for r in range(25):
        state = [state[i] ^ subkeys[r][i] for i in range(4)]
        state = _shift_row(_sub_column(state))
    state = [state[i] ^ subkeys[25][i] for i in range(4)]
    return _state_to_int(state)


def _decrypt(value: int, key: int, bits: int) -> int:
    subkeys = _schedule80(key) if bits == 80 else _schedule128(key)
    state = _int_to_state(value)
    state = [state[i] ^ subkeys[25][i] for i in range(4)]
    for r in range(24, -1, -1):
        state = _sub_column_inv(_shift_row_inv(state))
        state = [state[i] ^ subkeys[r][i] for i in range(4)]
    return _state_to_int(state)


class RectangleCipher(BlockCipher):
    block_bytes = 8

    def __init__(self, key: bytes):
        if len(key) not in (10, 16):
            raise ValueError("RECTANGLE key must be 10 or 16 bytes")
        self.key = int.from_bytes(key, "big")
        self.key_bytes = len(key)
        self.key_bits = len(key) * 8

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("RECTANGLE block must be 8 bytes")
        value = _encrypt(int.from_bytes(block, "big"), self.key, self.key_bits)
        return value.to_bytes(8, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("RECTANGLE block must be 8 bytes")
        value = _decrypt(int.from_bytes(block, "big"), self.key, self.key_bits)
        return value.to_bytes(8, "big")
