"""Reference implementation of Skein-512 (Threefish-512 + UBI, SHA-3 finalist v1.3).

Supports Skein-512-256 and Skein-512-512 per Skein v1.3 specification
(Ferguson, Lucks, Schneier, Whiting, Bellare, Kohno, Callas, Walker).
"""
from __future__ import annotations

import struct
from typing import Optional

MASK64 = 0xFFFFFFFFFFFFFFFF
_C240 = 0x1BD11BDAA9FC1A22

# Threefish-512 rotation constants (Skein v1.3, 8-round cycle)
_ROT_512 = (
    (46, 36, 19, 37),
    (33, 27, 14, 42),
    (17, 49, 36, 39),
    (44, 9, 54, 56),
    (39, 30, 34, 24),
    (13, 50, 10, 17),
    (25, 29, 39, 43),
    (8, 35, 56, 22),
)

# Threefish-512 word permutation pi(i)
_PERM_512 = (2, 1, 4, 7, 6, 5, 0, 3)

# UBI block types
_TYPE_CFG = 4
_TYPE_MSG = 48
_TYPE_OUT = 63

_FLAG_FIRST = 1 << 62
_FLAG_FINAL = 1 << 63


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64


def threefish512_encrypt(key_words: list[int], tweak: tuple[int, int], block_words: list[int]) -> list[int]:
    """Encrypt one 512-bit block (8 x uint64) with Threefish-512 (72 rounds)."""
    k8 = _C240
    for kw in key_words:
        k8 ^= kw
    ks = key_words + [k8]
    ts = [tweak[0], tweak[1], tweak[0] ^ tweak[1]]

    v = list(block_words)
    for d in range(72):
        if d % 4 == 0:
            s = d // 4
            for i in range(8):
                v[i] = (v[i] + ks[(s + i) % 9]) & MASK64
            v[5] = (v[5] + ts[s % 3]) & MASK64
            v[6] = (v[6] + ts[(s + 1) % 3]) & MASK64
            v[7] = (v[7] + s) & MASK64

        rots = _ROT_512[d & 7]
        for j in range(4):
            a, b = v[2 * j], v[2 * j + 1]
            a = (a + b) & MASK64
            b = _rotl64(b, rots[j]) ^ a
            v[2 * j], v[2 * j + 1] = a, b

        v = [v[_PERM_512[i]] for i in range(8)]

    # Final subkey addition (s = 18)
    s = 18
    for i in range(8):
        v[i] = (v[i] + ks[(s + i) % 9]) & MASK64
    v[5] = (v[5] + ts[s % 3]) & MASK64
    v[6] = (v[6] + ts[(s + 1) % 3]) & MASK64
    v[7] = (v[7] + s) & MASK64
    return v


def _ubi512(g: list[int], msg: bytes, block_type: int) -> list[int]:
    """Process message bytes through UBI-512 with Threefish-512."""
    n = len(msg)
    if n == 0:
        blocks = [(bytes(64), 0)]
    else:
        blocks = []
        for off in range(0, n, 64):
            chunk = msg[off:off + 64]
            blocks.append((chunk.ljust(64, b"\x00"), len(chunk)))

    pos = 0
    for idx, (blk, real_len) in enumerate(blocks):
        pos += real_len
        t0 = pos & MASK64
        t1 = (block_type & 0x3F) << 56
        if idx == 0:
            t1 |= _FLAG_FIRST
        if idx == len(blocks) - 1:
            t1 |= _FLAG_FINAL
        m_words = list(struct.unpack("<8Q", blk))
        enc = threefish512_encrypt(g, (t0, t1), m_words)
        g = [enc[i] ^ m_words[i] for i in range(8)]
    return g


def skein512_digest(data: bytes, digest_bits: int = 256) -> bytes:
    if digest_bits not in (224, 256, 384, 512):
        raise ValueError(f"unsupported Skein-512 digest size: {digest_bits}")
    # Configuration block: "SHA3" + version 1 + reserved + output_bit_length + 0s (32 bytes)
    cfg = b"SHA3" + struct.pack("<HHQ", 1, 0, digest_bits) + bytes(16)
    g = _ubi512([0] * 8, cfg, _TYPE_CFG)
    g = _ubi512(g, data, _TYPE_MSG)
    out_words = _ubi512(g, struct.pack("<Q", 0), _TYPE_OUT)
    return struct.pack("<8Q", *out_words)[: digest_bits // 8]


class SkeinHash:
    """Skein-512 SHA-3 finalist cryptographic hash function (Threefish-512 + UBI)."""

    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if key:
            raise ValueError("Skein does not take a key")
        self.variant = variant or "Skein-512-256"
        if "512-512" in self.variant or self.variant.endswith("-512"):
            self.digest_bits = 512
        elif "384" in self.variant:
            self.digest_bits = 384
        elif "224" in self.variant:
            self.digest_bits = 224
        else:
            self.digest_bits = 256

    def digest(self, data: bytes) -> bytes:
        return skein512_digest(data, self.digest_bits)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hash_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.hash_hex(plaintext_hex)
