"""Reference implementation of HIGHT (ISO/IEC 18033-3).

HIGHT is a 64-bit block cipher with a 128-bit key and 32 ARX rounds.  The
implementation follows the KISA specification and its official test vectors.
"""

from __future__ import annotations

from .base import BlockCipher

MASK8 = 0xFF


def _rol8(x: int, n: int) -> int:
    n %= 8
    return ((x << n) | (x >> (8 - n))) & MASK8


def _f0(x: int) -> int:
    return _rol8(x, 1) ^ _rol8(x, 2) ^ _rol8(x, 7)


def _f1(x: int) -> int:
    return _rol8(x, 3) ^ _rol8(x, 4) ^ _rol8(x, 6)


def _key_schedule(key: bytes) -> tuple[list[int], list[int]]:
    # The published vectors list the key as K15..K0; canonical K0..K15 is
    # the reverse.
    k = list(key[::-1])
    wk = [k[12], k[13], k[14], k[15], k[0], k[1], k[2], k[3]]
    s = [0, 1, 0, 1, 1, 0, 1]
    d = [0] * 128
    d[0] = sum(s[i] << i for i in range(7))
    for i in range(1, 128):
        s.append(s[i + 2] ^ s[i - 1])
        d[i] = sum(s[i + j] << j for j in range(7))
    sk = [0] * 128
    for i in range(8):
        for j in range(8):
            sk[16 * i + j] = (k[(j - i) % 8] + d[16 * i + j]) & MASK8
            sk[16 * i + j + 8] = (k[((j - i) % 8) + 8] + d[16 * i + j + 8]) & MASK8
    return wk, sk


class HightCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes):
        if len(key) != self.key_bytes:
            raise ValueError("HIGHT requires a 16-byte key")
        self.whitening, self.subkeys = _key_schedule(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("HIGHT block must be 8 bytes")
        p = list(block[::-1])
        wk = self.whitening
        sk = self.subkeys
        x = [
            (p[0] + wk[0]) & MASK8, p[1],
            p[2] ^ wk[1], p[3],
            (p[4] + wk[2]) & MASK8, p[5],
            p[6] ^ wk[3], p[7],
        ]
        for i in range(31):
            x = [
                x[7] ^ ((_f0(x[6]) + sk[4 * i + 3]) & MASK8),
                x[0],
                (x[1] + (_f1(x[0]) ^ sk[4 * i])) & MASK8,
                x[2],
                x[3] ^ ((_f0(x[2]) + sk[4 * i + 1]) & MASK8),
                x[4],
                (x[5] + (_f1(x[4]) ^ sk[4 * i + 2])) & MASK8,
                x[6],
            ]
        x = [
            x[0],
            (x[1] + (_f1(x[0]) ^ sk[124])) & MASK8,
            x[2],
            x[3] ^ ((_f0(x[2]) + sk[125]) & MASK8),
            x[4],
            (x[5] + (_f1(x[4]) ^ sk[126])) & MASK8,
            x[6],
            x[7] ^ ((_f0(x[6]) + sk[127]) & MASK8),
        ]
        c = [
            (x[0] + wk[4]) & MASK8, x[1],
            x[2] ^ wk[5], x[3],
            (x[4] + wk[6]) & MASK8, x[5],
            x[6] ^ wk[7], x[7],
        ]
        return bytes(c[::-1])

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("HIGHT block must be 8 bytes")
        c = list(block[::-1])
        wk = self.whitening
        sk = self.subkeys
        x = [
            (c[0] - wk[4]) & MASK8, c[1],
            c[2] ^ wk[5], c[3],
            (c[4] - wk[6]) & MASK8, c[5],
            c[6] ^ wk[7], c[7],
        ]
        # Inverse final round.
        y0, y1, y2, y3, y4, y5, y6, y7 = x
        x = [
            y0,
            (y1 - (_f1(y0) ^ sk[124])) & MASK8,
            y2,
            y3 ^ ((_f0(y2) + sk[125]) & MASK8),
            y4,
            (y5 - (_f1(y4) ^ sk[126])) & MASK8,
            y6,
            y7 ^ ((_f0(y6) + sk[127]) & MASK8),
        ]
        # Inverse rounds 30..0.
        for i in range(30, -1, -1):
            nxt = x
            x0 = nxt[1]
            x2 = nxt[3]
            x4 = nxt[5]
            x6 = nxt[7]
            x7 = nxt[0] ^ ((_f0(x6) + sk[4 * i + 3]) & MASK8)
            x1 = (nxt[2] - (_f1(x0) ^ sk[4 * i])) & MASK8
            x3 = nxt[4] ^ ((_f0(x2) + sk[4 * i + 1]) & MASK8)
            x5 = (nxt[6] - (_f1(x4) ^ sk[4 * i + 2])) & MASK8
            x = [x0, x1, x2, x3, x4, x5, x6, x7]
        p = [
            (x[0] - wk[0]) & MASK8, x[1],
            x[2] ^ wk[1], x[3],
            (x[4] - wk[2]) & MASK8, x[5],
            x[6] ^ wk[3], x[7],
        ]
        return bytes(p[::-1])
