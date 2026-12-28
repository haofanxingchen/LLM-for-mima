"""Reference implementation of AES-CMAC (NIST SP 800-38B / IETF RFC 4493).

Implements pure subkey generation (K1, K2 via GF(2^128) doubling with R_b = 0x87)
and CBC-MAC with final-block padding/XOR, matching RFC 4493 Section 4 test vectors
bit-for-bit.
"""

from __future__ import annotations

from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_RB_128 = 0x87


def _aes_ecb_block(key: bytes, blk: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(blk) + enc.finalize()


def _dbl128(blk: bytes) -> bytes:
    v = int.from_bytes(blk, "big")
    msb = (v >> 127) & 1
    out = ((v << 1) & ((1 << 128) - 1)) ^ (_RB_128 if msb else 0)
    return out.to_bytes(16, "big")


def cmac_subkeys(key: bytes) -> Tuple[bytes, bytes]:
    l_blk = _aes_ecb_block(key, bytes(16))
    k1 = _dbl128(l_blk)
    k2 = _dbl128(k1)
    return k1, k2


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    """Compute the 16-byte RFC 4493 / NIST SP 800-38B AES-CMAC tag."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES-CMAC key must be 16, 24, or 32 bytes")
    k1, k2 = cmac_subkeys(key)
    n = (len(msg) + 15) // 16
    if n == 0:
        n = 1
        complete = False
    else:
        complete = (len(msg) % 16 == 0)

    if complete:
        last_raw = msg[(n - 1) * 16 : n * 16]
        m_last = bytes(a ^ b for a, b in zip(last_raw, k1))
    else:
        rem = msg[(n - 1) * 16 :]
        padded = rem + b"\x80" + bytes(15 - len(rem))
        m_last = bytes(a ^ b for a, b in zip(padded, k2))

    x = bytes(16)
    for i in range(n - 1):
        blk = msg[i * 16 : (i + 1) * 16]
        x = _aes_ecb_block(key, bytes(a ^ b for a, b in zip(x, blk)))
    return _aes_ecb_block(key, bytes(a ^ b for a, b in zip(x, m_last)))


class AesCmacMac:
    """NIST SP 800-38B / RFC 4493 AES-CMAC adapter for SymAgent."""

    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-CMAC key must be 16, 24, or 32 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.variant = variant or f"AES-{len(key) * 8}-CMAC"

    def digest(self, msg: bytes) -> bytes:
        return aes_cmac(self.key, msg)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
