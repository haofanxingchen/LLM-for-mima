"""GOST R 34.13-2015 §5.6 Magma-CMAC (64-bit OMAC1, Rb=0x1B)."""
from __future__ import annotations

from typing import Optional

from .magma import MagmaCipher


def _dbl64(blk: bytes) -> bytes:
    v = int.from_bytes(blk, "big")
    msb = (v >> 63) & 1
    v = ((v << 1) & ((1 << 64) - 1)) ^ (0x1B if msb else 0)
    return v.to_bytes(8, "big")


def magma_cmac(key: bytes, msg: bytes) -> bytes:
    mc = MagmaCipher(key)
    l_blk = mc.encrypt_block(bytes(8))
    k1 = _dbl64(l_blk)
    k2 = _dbl64(k1)
    n = (len(msg) + 7) // 8
    if n == 0:
        n = 1
        complete = False
    else:
        complete = (len(msg) % 8 == 0)
    if complete:
        m_last = bytes(a ^ b for a, b in zip(msg[(n - 1) * 8 : n * 8], k1))
    else:
        rem = msg[(n - 1) * 8 :]
        padded = rem + bytes([0x80]) + bytes(7 - len(rem))
        m_last = bytes(a ^ b for a, b in zip(padded, k2))
    x = bytes(8)
    for i in range(n - 1):
        blk = msg[i * 8 : (i + 1) * 8]
        x = mc.encrypt_block(bytes(a ^ b for a, b in zip(x, blk)))
    return mc.encrypt_block(bytes(a ^ b for a, b in zip(x, m_last)))


class MagmaCmacCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.variant = variant or "Magma-CMAC"

    def digest(self, data: bytes) -> bytes:
        return magma_cmac(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
