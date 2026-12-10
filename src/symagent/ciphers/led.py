"""Reference implementation of LED-64 and LED-128.

LED is a 64-bit nibble-oriented SPN with 32/48 rounds.  The implementation
uses the two-word state layout and round constants of the design paper.
"""

from __future__ import annotations

from .base import BlockCipher

SBOX = [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2]
SBOX_INV = [0] * 16
for _i, _v in enumerate(SBOX):
    SBOX_INV[_v] = _i

MDS = [
    [0x4, 0x1, 0x2, 0x2],
    [0x8, 0x6, 0x5, 0x6],
    [0xB, 0xE, 0xA, 0x9],
    [0x2, 0x2, 0xF, 0xB],
]
RC = [
    0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3E, 0x3D, 0x3B, 0x37, 0x2F, 0x1E, 0x3C,
    0x39, 0x33, 0x27, 0x0E, 0x1D, 0x3A, 0x35, 0x2B, 0x16, 0x2C, 0x18, 0x30,
    0x21, 0x02, 0x05, 0x0B, 0x17, 0x2E, 0x1C, 0x38, 0x31, 0x23, 0x06, 0x0D,
    0x1B, 0x36, 0x2D, 0x1A, 0x34, 0x29, 0x12, 0x24, 0x08, 0x11, 0x22, 0x04,
]


def _gm(a: int, b: int) -> int:
    out = 0
    for _ in range(4):
        if b & 1:
            out ^= a
        high = a & 0x8
        a = (a << 1) & 0xF
        if high:
            a ^= 0x3
        b >>= 1
    return out


def _mat_inv(matrix: list[list[int]]) -> list[list[int]]:
    n = 4
    aug = [[matrix[i][j] for j in range(n)] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        pivot = next(r for r in range(col, n) if aug[r][col])
        aug[col], aug[pivot] = aug[pivot], aug[col]
        inv = next(v for v in range(1, 16) if _gm(aug[col][col], v) == 1)
        aug[col] = [_gm(v, inv) for v in aug[col]]
        for r in range(n):
            if r != col and aug[r][col]:
                factor = aug[r][col]
                aug[r] = [a ^ _gm(factor, b) for a, b in zip(aug[r], aug[col])]
    return [row[n:] for row in aug]


MDS_INV = _mat_inv(MDS)


def _rol16(x: int, n: int) -> int:
    n &= 0xF
    return ((x << n) | (x >> (16 - n))) & 0xFFFF if n else x & 0xFFFF


def _ror16(x: int, n: int) -> int:
    n &= 0xF
    return ((x >> n) | (x << (16 - n))) & 0xFFFF if n else x & 0xFFFF


def _add_key(b0: int, b1: int, key: list[int], flag: int) -> tuple[int, int]:
    if flag and len(key) == 4:
        return b0 ^ key[2], b1 ^ key[3]
    return b0 ^ key[0], b1 ^ key[1]


def _add_constants(b0: int, b1: int, r: int) -> tuple[int, int]:
    c = RC[r]
    b0 ^= (((c >> 3) & 7) << 24) ^ (1 << 12) ^ ((c & 7) << 8)
    b1 ^= (2 << 28) ^ (((c >> 3) & 7) << 24) ^ (3 << 12) ^ ((c & 7) << 8)
    return b0, b1


def _sub_cells(b0: int, b1: int, inverse: bool = False) -> tuple[int, int]:
    table = SBOX_INV if inverse else SBOX
    out0 = out1 = 0
    for i in range(8):
        shift = 28 - 4 * i
        out0 |= table[(b0 >> shift) & 0xF] << shift
        out1 |= table[(b1 >> shift) & 0xF] << shift
    return out0, out1


def _shift_rows(b0: int, b1: int, inverse: bool = False) -> tuple[int, int]:
    rot = _ror16 if inverse else _rol16
    b0 = ((b0 >> 16) << 16) | rot(b0 & 0xFFFF, 4)
    b1 = (rot((b1 >> 16) & 0xFFFF, 8) << 16) | rot(b1 & 0xFFFF, 12)
    return b0, b1


def _mix_columns(b0: int, b1: int, matrix: list[list[int]]) -> tuple[int, int]:
    out0 = out1 = 0
    for i in range(4):
        t = [
            (b0 >> (28 - 4 * i)) & 0xF,
            (b0 >> (12 - 4 * i)) & 0xF,
            (b1 >> (28 - 4 * i)) & 0xF,
            (b1 >> (12 - 4 * i)) & 0xF,
        ]
        vals = [0, 0, 0, 0]
        for row in range(4):
            vals[row] = 0
            for col in range(4):
                vals[row] ^= _gm(t[col], matrix[row][col])
        out0 ^= vals[0] << (28 - 4 * i)
        out0 ^= vals[1] << (12 - 4 * i)
        out1 ^= vals[2] << (28 - 4 * i)
        out1 ^= vals[3] << (12 - 4 * i)
    return out0, out1


def _round_flags(rounds: int) -> list[int | None]:
    flags: list[int | None] = [None] * rounds
    flag = 0
    for r in range(rounds):
        if r % 4 == 0:
            flags[r] = flag
            flag ^= 1
    return flags


class LedCipher(BlockCipher):
    block_bytes = 8

    def __init__(self, key: bytes):
        if len(key) not in (8, 16):
            raise ValueError("LED key must be 8 or 16 bytes")
        self.key = [int.from_bytes(key[i:i + 4], "big") for i in range(0, len(key), 4)]
        self.key_bytes = len(key)
        self.rounds = 32 if len(key) == 8 else 48
        self.flags = _round_flags(self.rounds)

    def _crypt(self, block: bytes, decrypt: bool = False) -> bytes:
        if len(block) != 8:
            raise ValueError("LED block must be 8 bytes")
        b0 = int.from_bytes(block[:4], "big")
        b1 = int.from_bytes(block[4:], "big")
        if decrypt:
            b0, b1 = _add_key(b0, b1, self.key, 0)
            for r in range(self.rounds - 1, -1, -1):
                b0, b1 = _mix_columns(b0, b1, MDS_INV)
                b0, b1 = _shift_rows(b0, b1, inverse=True)
                b0, b1 = _sub_cells(b0, b1, inverse=True)
                b0, b1 = _add_constants(b0, b1, r)
                if self.flags[r] is not None:
                    b0, b1 = _add_key(b0, b1, self.key, self.flags[r])
        else:
            for r in range(self.rounds):
                if self.flags[r] is not None:
                    b0, b1 = _add_key(b0, b1, self.key, self.flags[r])
                b0, b1 = _add_constants(b0, b1, r)
                b0, b1 = _sub_cells(b0, b1)
                b0, b1 = _shift_rows(b0, b1)
                b0, b1 = _mix_columns(b0, b1, MDS)
            b0, b1 = _add_key(b0, b1, self.key, 0)
        return b0.to_bytes(4, "big") + b1.to_bytes(4, "big")

    def encrypt_block(self, block: bytes) -> bytes:
        return self._crypt(block, False)

    def decrypt_block(self, block: bytes) -> bytes:
        return self._crypt(block, True)
