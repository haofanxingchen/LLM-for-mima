"""ISO/IEC 9797-1 Algorithm 5 / RFC 4493 OMAC1 SEED-128-CMAC."""
from __future__ import annotations

from typing import Optional

from .seed import SeedCipher


def _dbl128(blk: bytes) -> bytes:
    val = int.from_bytes(blk, "big")
    msb = val >> 127
    out = ((val << 1) & ((1 << 128) - 1)) ^ (0x87 if msb else 0)
    return out.to_bytes(16, "big")


def seed_cmac(key: bytes, msg: bytes) -> bytes:
    seed = SeedCipher(key)
    l = seed.encrypt_block(bytes(16))
    k1 = _dbl128(l)
    k2 = _dbl128(k1)
    n = (len(msg) + 15) // 16
    if n == 0:
        n = 1
        complete = False
    else:
        complete = (len(msg) % 16) == 0
    if complete:
        m_last = bytes(a ^ b for a, b in zip(msg[(n - 1) * 16 :], k1))
    else:
        rem = msg[(n - 1) * 16 :]
        padded = rem + bytes([0x80]) + bytes(15 - len(rem))
        m_last = bytes(a ^ b for a, b in zip(padded, k2))
    x = bytes(16)
    for i in range(n - 1):
        blk = msg[i * 16 : (i + 1) * 16]
        x = seed.encrypt_block(bytes(a ^ b for a, b in zip(x, blk)))
    return seed.encrypt_block(bytes(a ^ b for a, b in zip(x, m_last)))


class SeedCmacCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._variant = variant or "SEED-128-CMAC"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return seed_cmac(self._key, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def digest(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.encrypt_hex(data_hex)
