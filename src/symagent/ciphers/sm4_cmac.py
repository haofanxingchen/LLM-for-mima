"""SM4-CMAC (GB/T 15852.1 / NIST SP 800-38B OMAC1 over SM4).

Pure-Python OMAC1 / CMAC instantiated with SymAgent's verified SM4-128 block cipher
and GF(2^128) subkey doubling (R_b = 0x87).
"""

from __future__ import annotations

from typing import Tuple

from .aes_cmac import _dbl128
from .sm4 import Sm4Cipher


def _generic_cmac(blk_cipher, msg: bytes) -> bytes:
    l_blk = blk_cipher.encrypt_block(bytes(16))
    k1 = _dbl128(l_blk)
    k2 = _dbl128(k1)
    n = (len(msg) + 15) // 16
    if n == 0:
        n = 1
        complete = False
    else:
        complete = (len(msg) % 16 == 0)
    if complete:
        m_last = bytes(a ^ b for a, b in zip(msg[(n - 1) * 16 : n * 16], k1))
    else:
        rem = msg[(n - 1) * 16 :]
        padded = rem + b"\x80" + bytes(15 - len(rem))
        m_last = bytes(a ^ b for a, b in zip(padded, k2))
    x = bytes(16)
    for i in range(n - 1):
        blk = msg[i * 16 : (i + 1) * 16]
        x = blk_cipher.encrypt_block(bytes(a ^ b for a, b in zip(x, blk)))
    return blk_cipher.encrypt_block(bytes(a ^ b for a, b in zip(x, m_last)))


def sm4_cmac(key: bytes, msg: bytes) -> bytes:
    return _generic_cmac(Sm4Cipher(key), msg)


class Sm4CmacCipher:
    name = "SM4-CMAC"

    def __init__(self, key: bytes, *, variant: str = "SM4-128-CMAC"):
        if len(key) != 16:
            raise ValueError("SM4-CMAC requires 16-byte SM4 key")
        self.key = bytes(key)
        self.variant = variant

    def digest(self, data: bytes) -> bytes:
        return sm4_cmac(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
