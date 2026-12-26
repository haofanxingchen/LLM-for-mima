"""Pure-Python reference implementation of Chaskey MAC (SAC 2014 / ISO/IEC 29192-6).

Supports both the original 8-round Chaskey and the conservative 12-round
Chaskey-12 (Chaskey-LTS) standardized in ISO/IEC 29192-6:2019, plus reduced-round
permutation evaluation for differential-linear cryptanalysis.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

MASK32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def chaskey_perm(v: List[int], rounds: int = 12) -> List[int]:
    """Apply ``rounds`` of the 128-bit ARX Chaskey permutation ``pi``."""
    v0, v1, v2, v3 = [x & MASK32 for x in v]
    for _ in range(rounds):
        v0 = (v0 + v1) & MASK32
        v1 = _rotl32(v1, 5) ^ v0
        v0 = _rotl32(v0, 16)
        v2 = (v2 + v3) & MASK32
        v3 = _rotl32(v3, 8) ^ v2
        v0 = (v0 + v3) & MASK32
        v3 = _rotl32(v3, 13) ^ v0
        v2 = (v2 + v1) & MASK32
        v1 = _rotl32(v1, 7) ^ v2
        v2 = _rotl32(v2, 16)
    return [v0, v1, v2, v3]


def _times_two(k: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    """Multiply 128-bit little-endian key words by x in GF(2^128) (Chaskey spec)."""
    c = 0x0087 if (k[3] & 0x80000000) else 0
    return (
        ((k[0] << 1) ^ c) & MASK32,
        ((k[1] << 1) | (k[0] >> 31)) & MASK32,
        ((k[2] << 1) | (k[1] >> 31)) & MASK32,
        ((k[3] << 1) | (k[2] >> 31)) & MASK32,
    )


def chaskey_subkeys(key: bytes) -> Tuple[Tuple[int, int, int, int], Tuple[int, int, int, int], Tuple[int, int, int, int]]:
    if len(key) != 16:
        raise ValueError("Chaskey requires a 16-byte (128-bit) key")
    k = struct.unpack("<4I", key)
    k1 = _times_two(k)
    k2 = _times_two(k1)
    return k, k1, k2


def chaskey_mac(
    key: bytes,
    msg: bytes,
    *,
    rounds: int = 12,
    tag_bytes: int = 8,
) -> bytes:
    """Compute Chaskey MAC tag (default Chaskey-12 with 8-byte/64-bit tag per reference KAT)."""
    k, k1, k2 = chaskey_subkeys(key)
    v = list(k)

    mlen = len(msg)
    if mlen != 0 and mlen % 16 == 0:
        n_full = (mlen // 16) - 1
        last_block = msg[n_full * 16:]
        last_subkey = k1
    else:
        n_full = mlen // 16
        rem = msg[n_full * 16:]
        last_block = rem + b"\x01" + bytes(15 - len(rem))
        last_subkey = k2

    for i in range(n_full):
        m = struct.unpack("<4I", msg[i * 16:(i + 1) * 16])
        v = [v[j] ^ m[j] for j in range(4)]
        v = chaskey_perm(v, rounds=rounds)

    m_last = struct.unpack("<4I", last_block)
    v = [v[j] ^ m_last[j] ^ last_subkey[j] for j in range(4)]
    v = chaskey_perm(v, rounds=rounds)
    v = [v[j] ^ last_subkey[j] for j in range(4)]
    return struct.pack("<4I", *v)[:tag_bytes]


class ChaskeyMac:
    """ISO/IEC 29192-6 Chaskey MAC adapter with ``digest_hex`` for ``symagent verify``."""

    key_bytes = 16
    block_bytes = 16

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) != 16:
            raise ValueError("Chaskey key must be 16 bytes")
        self.key = key
        self.variant = variant or "Chaskey-12"
        self.rounds = 8 if "8" in self.variant and "128" not in self.variant else 12
        self.tag_bytes = 16 if "128" in self.variant else 8

    def digest(self, msg: bytes) -> bytes:
        return chaskey_mac(self.key, msg, rounds=self.rounds, tag_bytes=self.tag_bytes)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()
