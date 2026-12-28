"""BLAKE2Xs Extendable-Output Function (Aumasson, Neves, Wilcox-O'Hearn & Winnerlein, 2016).

Pure-Python implementation of the official BLAKE2X specification (blake2x.pdf)
for BLAKE2Xs:
- Stage 1 (Root H_0): BLAKE2s with digest_length=32, fanout=1, depth=1,
  and 16-bit `xof_length` embedded in parameter block word P[3] (bytes 12..13).
- Stage 2 (Squeeze B_i): For i = 0, 1, ..., ceil(out_len / 32) - 1, run BLAKE2s
  on H_0 with fanout=0, depth=0, leaf_length=32, node_offset=i, node_depth=0,
  inner_length=32, xof_length=out_len, and digest_length=min(32, remaining).
"""

from __future__ import annotations

import struct
from typing import List, Optional

_IV_S = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_SIGMA = (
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
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _g(v: List[int], a: int, b: int, c: int, d: int, x: int, y: int) -> None:
    v[a] = (v[a] + v[b] + x) & _MASK32
    v[d] = _rotr32(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & _MASK32
    v[b] = _rotr32(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + y) & _MASK32
    v[d] = _rotr32(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & _MASK32
    v[b] = _rotr32(v[b] ^ v[c], 7)


def _compress_s(h: List[int], block: bytes, t: int, last: bool) -> List[int]:
    m = struct.unpack("<16I", block)
    v = list(h) + list(_IV_S)
    v[12] ^= t & _MASK32
    v[13] ^= (t >> 32) & _MASK32
    if last:
        v[14] ^= _MASK32
    for r in range(10):
        s = _SIGMA[r]
        _g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
        _g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
        _g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
        _g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
        _g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
        _g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
        _g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
        _g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
    return [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]


def _blake2s_with_param(data: bytes, param_bytes: bytes, digest_len: int) -> bytes:
    p_words = struct.unpack("<8I", param_bytes)
    h = [_IV_S[i] ^ p_words[i] for i in range(8)]
    if not data:
        h = _compress_s(h, bytes(64), 0, True)
    else:
        n_full = (len(data) - 1) // 64
        for idx in range(n_full):
            h = _compress_s(h, data[64 * idx : 64 * (idx + 1)], 64 * (idx + 1), False)
        rem = data[64 * n_full :]
        h = _compress_s(h, rem.ljust(64, b"\x00"), len(data), True)
    return struct.pack("<8I", *h)[:digest_len]


def blake2xs_digest(data: bytes, out_len: int = 32, *, key: bytes = b"") -> bytes:
    """Compute official BLAKE2Xs XOF output of exact byte length `out_len` (1..65534)."""
    if not (1 <= out_len <= 0xFFFE):
        raise ValueError("BLAKE2Xs out_len must be in 1..65534")
    if len(key) > 32:
        raise ValueError("BLAKE2Xs key must be <= 32 bytes")

    # Root parameter block (32 bytes): digest_len=32, key_len, fanout=1, depth=1, xof_len=out_len
    p0 = struct.pack("<BBBBIIHBB", 32, len(key), 1, 1, 0, 0, out_len, 0, 0) + bytes(16)
    msg_in = (key.ljust(64, b"\x00") + data) if key else data
    h0 = _blake2s_with_param(msg_in, p0, 32)

    out = bytearray()
    n_blocks = (out_len + 31) // 32
    for i in range(n_blocks):
        rem = min(32, out_len - len(out))
        pi = struct.pack("<BBBBIIHBB", rem, 0, 0, 0, 32, i, out_len, 0, 32) + bytes(16)
        out.extend(_blake2s_with_param(h0, pi, rem))
    return bytes(out)


class Blake2xHash:
    """SymAgent XOF adapter for BLAKE2Xs."""

    name = "BLAKE2Xs"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.variant = variant or "BLAKE2Xs-32"
        self.out_len = int(counter) if counter > 0 else (64 if "64" in self.variant else 32)

    def digest(self, data: bytes) -> bytes:
        return blake2xs_digest(data, self.out_len, key=self.key)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
