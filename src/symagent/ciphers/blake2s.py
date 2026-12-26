"""Pure-Python reference implementation of BLAKE2s (IETF RFC 7693).

Supports unkeyed hashing, keyed MAC mode (up to 32-byte key), arbitrary output
length (1..32 bytes), and configurable round count (default 10) for reduced-round
differential / diffusion cryptanalysis.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Sequence

MASK32 = 0xFFFFFFFF

IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

SIGMA = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
)


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _g(v: List[int], a: int, b: int, c: int, d: int, x: int, y: int) -> None:
    v[a] = (v[a] + v[b] + x) & MASK32
    v[d] = _rotr32(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & MASK32
    v[b] = _rotr32(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + y) & MASK32
    v[d] = _rotr32(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & MASK32
    v[b] = _rotr32(v[b] ^ v[c], 7)


def blake2s_compress(
    h: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    is_last: bool,
    rounds: int = 10,
) -> List[int]:
    """RFC 7693 §3.2 BLAKE2s compression function ``F`` (supports reduced ``rounds``)."""
    v = list(h[:8]) + list(IV)
    v[12] ^= counter & MASK32
    v[13] ^= (counter >> 32) & MASK32
    if is_last:
        v[14] ^= MASK32

    for r in range(rounds):
        s = SIGMA[r % 10]
        _g(v, 0, 4, 8, 12, block_words[s[0]], block_words[s[1]])
        _g(v, 1, 5, 9, 13, block_words[s[2]], block_words[s[3]])
        _g(v, 2, 6, 10, 14, block_words[s[4]], block_words[s[5]])
        _g(v, 3, 7, 11, 15, block_words[s[6]], block_words[s[7]])
        _g(v, 0, 5, 10, 15, block_words[s[8]], block_words[s[9]])
        _g(v, 1, 6, 11, 12, block_words[s[10]], block_words[s[11]])
        _g(v, 2, 7, 8, 13, block_words[s[12]], block_words[s[13]])
        _g(v, 3, 4, 9, 14, block_words[s[14]], block_words[s[15]])

    return [(h[i] ^ v[i] ^ v[i + 8]) & MASK32 for i in range(8)]


def blake2s_digest(
    data: bytes,
    *,
    key: bytes = b"",
    digest_size: int = 32,
    rounds: int = 10,
) -> bytes:
    """Compute RFC 7693 BLAKE2s digest (unkeyed or keyed)."""
    if not (1 <= digest_size <= 32):
        raise ValueError("BLAKE2s digest_size must be in 1..32")
    if len(key) > 32:
        raise ValueError("BLAKE2s key length must be <= 32 bytes")

    h = list(IV)
    h[0] ^= 0x01010000 ^ (len(key) << 8) ^ digest_size

    buf = bytearray()
    if key:
        buf.extend(key)
        buf.extend(bytes(64 - len(key)))
    buf.extend(data)

    if len(buf) == 0:
        words = (0,) * 16
        h = blake2s_compress(h, words, 0, is_last=True, rounds=rounds)
    else:
        total = len(buf)
        nblocks = (total + 63) // 64
        for idx in range(nblocks):
            start = idx * 64
            chunk = bytes(buf[start:start + 64])
            is_last = (idx == nblocks - 1)
            counter = total if is_last else (start + 64)
            if len(chunk) < 64:
                chunk = chunk + bytes(64 - len(chunk))
            words = struct.unpack("<16I", chunk)
            h = blake2s_compress(h, words, counter, is_last=is_last, rounds=rounds)

    return struct.pack("<8I", *h)[:digest_size]


class Blake2sHash:
    """RFC 7693 BLAKE2s adapter with ``digest_hex`` for ``symagent verify``."""

    block_bytes = 64

    def __init__(
        self,
        key: bytes = b"",
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        self.key = key
        self.variant = variant or ("BLAKE2s-256-Keyed" if key else "BLAKE2s-256")
        self.digest_size = 32
        if variant and "128" in variant:
            self.digest_size = 16

    def digest(self, data: bytes) -> bytes:
        return blake2s_digest(data, key=self.key, digest_size=self.digest_size)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()
