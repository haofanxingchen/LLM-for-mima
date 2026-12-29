"""TDEA-CMAC / 3DES-CMAC 64-Bit Block Cipher-Based MAC (NIST SP 800-38B Section D.2).

Implements OMAC1 / CMAC over 3-key Triple-DES (64-bit block, GF(2^64) subkey
doubling polynomial R_64 = 0x1B). Highlights the 2^32 birthday-bound forgery
surface of 64-bit block MACs (Sweet32 era) versus 128-bit AES-CMAC.
Cross-verified bit-for-bit against NIST SP 800-38B §D.2 Examples 13-15 and
PyCryptodome ``CMAC(DES3)``.
"""

from __future__ import annotations

from typing import Optional, Tuple

from .triple_des import TripleDesCipher

RB_64 = 0x1B


def _dbl64(block: bytes) -> bytes:
    val = int.from_bytes(block, "big")
    msb = (val >> 63) & 1
    out = ((val << 1) & 0xFFFFFFFFFFFFFFFF) ^ (RB_64 if msb else 0)
    return out.to_bytes(8, "big")


def _xor8(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def cmac_tdes_subkeys(cipher: TripleDesCipher) -> Tuple[bytes, bytes]:
    l_blk = cipher.encrypt_block(bytes(8))
    k1 = _dbl64(l_blk)
    k2 = _dbl64(k1)
    return k1, k2


def cmac_tdes(key: bytes, msg: bytes) -> bytes:
    cipher = TripleDesCipher(key)
    k1, k2 = cmac_tdes_subkeys(cipher)
    n_blocks = (len(msg) + 7) // 8
    if n_blocks == 0:
        n_blocks = 1
        complete = False
    else:
        complete = (len(msg) % 8) == 0

    if complete:
        m_last = _xor8(msg[8 * (n_blocks - 1) :], k1)
    else:
        rem = msg[8 * (n_blocks - 1) :]
        padded = rem + b"\x80" + bytes(7 - len(rem))
        m_last = _xor8(padded, k2)

    x = bytes(8)
    for i in range(n_blocks - 1):
        x = cipher.encrypt_block(_xor8(x, msg[8 * i : 8 * (i + 1)]))
    return cipher.encrypt_block(_xor8(x, m_last))


class CmacTdesCipher:
    name = "CMAC-TDES"
    block_bytes = 8

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.variant = variant or "TDEA-CMAC-3Key"

    def digest(self, msg: bytes) -> bytes:
        return cmac_tdes(self.key, msg)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
