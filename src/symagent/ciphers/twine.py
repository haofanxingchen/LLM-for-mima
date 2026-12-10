"""Reference implementation of TWINE-80 and TWINE-128.

TWINE is a 64-bit lightweight block cipher with 80/128-bit keys and 36
rounds.  The state is 16 nibbles; the implementation follows the design
paper and its published test vectors.
"""

from __future__ import annotations

from .base import BlockCipher

SBOX = [0xC, 0x0, 0xF, 0xA, 0x2, 0xB, 0x9, 0x5, 0x8, 0x3, 0xD, 0x7, 0x1, 0xE, 0x6, 0x4]
SHUF = [5, 0, 1, 4, 7, 12, 3, 8, 13, 6, 9, 2, 15, 10, 11, 14]
SHUF_INV = [1, 2, 11, 6, 3, 0, 9, 4, 7, 10, 13, 14, 5, 8, 15, 12]
ROUND_CONST = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x03, 0x06, 0x0C, 0x18, 0x30, 0x23,
    0x05, 0x0A, 0x14, 0x28, 0x13, 0x26, 0x0F, 0x1E, 0x3C, 0x3B, 0x35, 0x29,
    0x11, 0x22, 0x07, 0x0E, 0x1C, 0x38, 0x33, 0x25, 0x09, 0x12, 0x24, 0x0B,
]
SUBKEY_80 = [1, 3, 4, 6, 13, 14, 15, 16]
SUBKEY_128 = [2, 3, 12, 15, 17, 18, 28, 31]


def _key_nibbles(key: bytes) -> list[int]:
    out = []
    for byte in key:
        out.extend([byte >> 4, byte & 0xF])
    return out


def _expand_key(key: bytes) -> list[list[int]]:
    n = len(key)
    if n not in (10, 16):
        raise ValueError("TWINE key must be 10 or 16 bytes")
    wk = _key_nibbles(key)
    rounds = []
    for i in range(35):
        if n == 10:
            rounds.append([wk[1], wk[3], wk[4], wk[6], wk[13], wk[14], wk[15], wk[16]])
            wk[1] ^= SBOX[wk[0]]
            wk[4] ^= SBOX[wk[16]]
            wk[7] ^= ROUND_CONST[i] >> 3
            wk[19] ^= ROUND_CONST[i] & 7
            tmp = wk[:4]
            for j in range(4):
                wk[4 * j:4 * j + 4] = wk[4 * j + 4:4 * j + 8]
            wk[16:20] = [tmp[1], tmp[2], tmp[3], tmp[0]]
        else:
            rounds.append([wk[2], wk[3], wk[12], wk[15], wk[17], wk[18], wk[28], wk[31]])
            wk[1] ^= SBOX[wk[0]]
            wk[4] ^= SBOX[wk[16]]
            wk[23] ^= SBOX[wk[30]]
            wk[7] ^= ROUND_CONST[i] >> 3
            wk[19] ^= ROUND_CONST[i] & 7
            tmp = wk[:4]
            for j in range(7):
                wk[4 * j:4 * j + 4] = wk[4 * j + 4:4 * j + 8]
            wk[28:32] = [tmp[1], tmp[2], tmp[3], tmp[0]]
    if n == 10:
        rounds.append([wk[1], wk[3], wk[4], wk[6], wk[13], wk[14], wk[15], wk[16]])
    else:
        rounds.append([wk[2], wk[3], wk[12], wk[15], wk[17], wk[18], wk[28], wk[31]])
    return rounds


class TwineCipher(BlockCipher):
    block_bytes = 8

    def __init__(self, key: bytes):
        if len(key) not in (10, 16):
            raise ValueError("TWINE key must be 10 or 16 bytes")
        self.key_bytes = len(key)
        self.round_keys = _expand_key(key)

    @staticmethod
    def _to_nibbles(block: bytes) -> list[int]:
        out = []
        for byte in block:
            out.extend([byte >> 4, byte & 0xF])
        return out

    @staticmethod
    def _from_nibbles(nibbles: list[int]) -> bytes:
        return bytes((nibbles[2 * i] << 4) | nibbles[2 * i + 1] for i in range(8))

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("TWINE block must be 8 bytes")
        x = self._to_nibbles(block)
        for r in range(35):
            rk = self.round_keys[r]
            for j in range(8):
                x[2 * j + 1] ^= SBOX[x[2 * j] ^ rk[j]]
            x = [x[SHUF.index(h)] for h in range(16)]
        rk = self.round_keys[35]
        for j in range(8):
            x[2 * j + 1] ^= SBOX[x[2 * j] ^ rk[j]]
        return self._from_nibbles(x)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("TWINE block must be 8 bytes")
        x = self._to_nibbles(block)
        for r in range(35, 0, -1):
            rk = self.round_keys[r]
            for j in range(8):
                x[2 * j + 1] ^= SBOX[x[2 * j] ^ rk[j]]
            x = [x[SHUF_INV.index(h)] for h in range(16)]
        rk = self.round_keys[0]
        for j in range(8):
            x[2 * j + 1] ^= SBOX[x[2 * j] ^ rk[j]]
        return self._from_nibbles(x)
