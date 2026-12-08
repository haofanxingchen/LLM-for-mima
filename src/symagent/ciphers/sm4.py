"""Reference implementation of SM4 (GB/T 32907-2016).

The S-box table is the standard SM4 S-box.  The implementation is written for
readability and is validated against the official test vector in the test suite.
"""

from __future__ import annotations

from .base import BlockCipher
from .sm4_sbox import SBOX

MASK32 = 0xFFFFFFFF

FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]
CK = [
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
    0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
    0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
    0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
    0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
]


def rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def tau(x: int) -> int:
    return (
        (SBOX[(x >> 24) & 0xFF] << 24)
        | (SBOX[(x >> 16) & 0xFF] << 16)
        | (SBOX[(x >> 8) & 0xFF] << 8)
        | SBOX[x & 0xFF]
    )


def t(x: int) -> int:
    b = tau(x)
    return b ^ rol32(b, 2) ^ rol32(b, 10) ^ rol32(b, 18) ^ rol32(b, 24)


def t_prime(x: int) -> int:
    b = tau(x)
    return b ^ rol32(b, 13) ^ rol32(b, 23)


def key_schedule(key: bytes) -> list[int]:
    if len(key) != 16:
        raise ValueError("SM4 key must be 16 bytes")
    mk = [int.from_bytes(key[i : i + 4], "big") for i in range(0, 16, 4)]
    k = [mk[i] ^ FK[i] for i in range(4)]
    rk: list[int] = []
    for i in range(32):
        nxt = k[i] ^ t_prime(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i])
        k.append(nxt)
        rk.append(nxt)
    return rk


class Sm4Cipher(BlockCipher):
    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes):
        self.round_keys = key_schedule(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("SM4 block must be 16 bytes")
        x = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 16, 4)]
        for i in range(32):
            x.append(x[i] ^ t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ self.round_keys[i]))
        out = x[32:36][::-1]
        return b"".join(v.to_bytes(4, "big") for v in out)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("SM4 block must be 16 bytes")
        x = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 16, 4)]
        for i in range(32):
            x.append(x[i] ^ t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ self.round_keys[31 - i]))
        out = x[32:36][::-1]
        return b"".join(v.to_bytes(4, "big") for v in out)
