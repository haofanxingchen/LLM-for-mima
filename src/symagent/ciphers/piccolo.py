"""Reference implementation of Piccolo-80 and Piccolo-128."""

from __future__ import annotations

from .base import BlockCipher

SBOX = [0xE, 0x4, 0xB, 0x2, 0x3, 0x8, 0x0, 0x9, 0x1, 0xA, 0x7, 0xF, 0x6, 0xC, 0x5, 0xD]
SBOX_INV = [0] * 16
for _i, _v in enumerate(SBOX):
    SBOX_INV[_v] = _i
M = [
    [0x2, 0x3, 0x1, 0x1],
    [0x1, 0x2, 0x3, 0x1],
    [0x1, 0x1, 0x2, 0x3],
    [0x3, 0x1, 0x1, 0x2],
]
C80 = [
    0x071C293D, 0x1F1A253E, 0x1718213F, 0x2F163D38, 0x27143939,
    0x3F12353A, 0x3710313B, 0x4F0E0D34, 0x470C0935, 0x5F0A0536,
    0x57080137, 0x6F061D30, 0x67041931, 0x7F021532, 0x77001133,
    0x8F3E6D2C, 0x873C692D, 0x9F3A652E, 0x9738612F, 0xAF367D28,
    0xA7347929, 0xBF32752A, 0xB730712B, 0xCF2E4D24, 0xC72C4925,
]
C128 = [
    0x6D45AD8A, 0x7543A189, 0x7D41A588, 0x454FB98F, 0x4D4DBD8E,
    0x554BB18D, 0x5D49B58C, 0x25578983, 0x2D558D82, 0x35538181,
    0x3D518580, 0x055F9987, 0x0D5D9D86, 0x155B9185, 0x1D599584,
    0xE567E99B, 0xED65ED9A, 0xF563E199, 0xFD61E598, 0xC56FF99F,
    0xCD6DFD9E, 0xD56BF19D, 0xDD69F59C, 0xA577C993, 0xAD75CD92,
    0xB573C191, 0xBD71C590, 0x857FD997, 0x8D7DDD96, 0x957BD195,
    0x9D79D594,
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


M_INV = _mat_inv(M)


def _f(data: bytes, inverse: bool = False) -> bytes:
    table = SBOX_INV if inverse else SBOX
    matrix = M_INV if inverse else M
    x = [
        table[data[0] >> 4],
        table[data[0] & 0xF],
        table[data[1] >> 4],
        table[data[1] & 0xF],
    ]
    y = [0] * 4
    for row in range(4):
        for col in range(4):
            y[row] ^= _gm(x[col], matrix[row][col])
    out = [table[y[0]], table[y[1]], table[y[2]], table[y[3]]]
    return bytes(((out[0] << 4) | out[1], (out[2] << 4) | out[3]))


_RP_MAP = [2, 7, 4, 1, 6, 3, 0, 5]
_RP_INV = [0] * 8
for _i, _v in enumerate(_RP_MAP):
    _RP_INV[_v] = _i


def _rp(data: bytes, inverse: bool = False) -> bytes:
    mapping = _RP_INV if inverse else _RP_MAP
    return bytes(data[mapping[i]] for i in range(8))


def _key_schedule(key: bytes) -> tuple[int, int, list[int], int]:
    n = len(key)
    if n == 10:
        rounds = 25
        constants = C80
    elif n == 16:
        rounds = 31
        constants = C128
    else:
        raise ValueError("Piccolo key must be 10 or 16 bytes")
    x = list(key)
    if n == 10:
        w0 = (x[0] << 24) ^ (x[3] << 16) ^ (x[2] << 8) ^ x[1]
        w1 = (x[8] << 24) ^ (x[7] << 16) ^ (x[6] << 8) ^ x[9]
        rk = []
        for r in range(rounds):
            value = constants[r]
            if r % 5 in (0, 2):
                value ^= (x[4] << 24) ^ (x[5] << 16) ^ (x[6] << 8) ^ x[7]
            elif r % 5 in (1, 4):
                value ^= (x[0] << 24) ^ (x[1] << 16) ^ (x[2] << 8) ^ x[3]
            else:
                value ^= (x[8] << 24) ^ (x[9] << 16) ^ (x[8] << 8) ^ x[9]
            rk.append(value)
        return w0, w1, rk, rounds

    w0 = (x[0] << 24) ^ (x[3] << 16) ^ (x[2] << 8) ^ x[1]
    w1 = (x[8] << 24) ^ (x[15] << 16) ^ (x[14] << 8) ^ x[9]
    y = x[:]
    rk = [0] * rounds
    for r in range(2 * rounds):
        c = (r + 2) % 8
        if c == 0:
            y = [x[4], x[5], x[2], x[3], x[12], x[13], x[14], x[15],
                 x[0], x[1], x[6], x[7], x[8], x[9], x[10], x[11]]
            x = y[:]
        if r % 2 == 0:
            rk[r // 2] ^= (constants[r // 2] & 0xFFFF0000) ^ (y[2 * c] << 24) ^ (y[2 * c + 1] << 16)
        else:
            rk[r // 2] ^= (constants[r // 2] & 0x0000FFFF) ^ (y[2 * c] << 8) ^ y[2 * c + 1]
    return w0, w1, rk, rounds


class PiccoloCipher(BlockCipher):
    block_bytes = 8

    def __init__(self, key: bytes):
        self.w0, self.w1, self.round_keys, self.rounds = _key_schedule(key)
        self.key_bytes = len(key)
        self.rk_words = [[(value >> 16) & 0xFFFF, value & 0xFFFF] for value in self.round_keys]

    def _core(self, block: bytes, w_in: int, w_out: int, rk_words: list[list[int]]) -> bytes:
        if len(block) != 8:
            raise ValueError("Piccolo block must be 8 bytes")
        b0 = int.from_bytes(block[:4], "big")
        b1 = int.from_bytes(block[4:], "big")
        b0 ^= w_in & 0xFFFF0000
        b1 ^= (w_in & 0xFFFF) << 16
        for r in range(self.rounds):
            b0 ^= rk_words[r][0]
            delta = _f(bytes(((b0 >> 24) & 0xFF, (b0 >> 16) & 0xFF)))
            b0 ^= (delta[0] << 8) | delta[1]
            b1 ^= rk_words[r][1]
            delta = _f(bytes(((b1 >> 24) & 0xFF, (b1 >> 16) & 0xFF)))
            b1 ^= (delta[0] << 8) | delta[1]
            if r != self.rounds - 1:
                permuted = _rp(b0.to_bytes(4, "big") + b1.to_bytes(4, "big"))
                b0 = int.from_bytes(permuted[:4], "big")
                b1 = int.from_bytes(permuted[4:], "big")
        b0 ^= w_out & 0xFFFF0000
        b1 ^= (w_out & 0xFFFF) << 16
        return b0.to_bytes(4, "big") + b1.to_bytes(4, "big")

    def encrypt_block(self, block: bytes) -> bytes:
        return self._core(block, self.w0, self.w1, self.rk_words)

    def decrypt_block(self, block: bytes) -> bytes:
        # Piccolo is an involution: use the same core with reversed round keys
        # and swapped whitening keys.
        dec_words = []
        for i in range(self.rounds):
            a = self.rk_words[self.rounds - 1 - i]
            dec_words.append(a if i % 2 == 0 else [a[1], a[0]])
        return self._core(block, self.w1, self.w0, dec_words)
