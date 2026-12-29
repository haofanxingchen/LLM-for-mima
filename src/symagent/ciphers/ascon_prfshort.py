"""CT-RSA 2024 Ascon-PrfShort Single-Permutation Short-Input PRF (<=128-bit messages).

Computes a 128-bit (or shorter) pseudorandom tag in a single Ascon-p[12] call with final key
feed-forward: IV = [128, len(M)*8, 12+64, tag_len*8, 0, 0, 0, 0] || K || M_padded.
"""
from __future__ import annotations

import struct
from typing import Optional

from .ascon import _permutation


def ascon_prfshort(key: bytes, message: bytes, *, tag_len: int = 16) -> bytes:
    if len(key) != 16:
        raise ValueError("Ascon-PrfShort requires a 16-byte key")
    if len(message) > 16:
        raise ValueError("Ascon-PrfShort supports messages up to 16 bytes (128 bits)")
    if not (1 <= tag_len <= 16):
        raise ValueError("Ascon-PrfShort tag_len must be 1..16 bytes")
    iv_bytes = bytes([128, len(message) * 8, 12 + 64, tag_len * 8, 0, 0, 0, 0])
    iv = struct.unpack(">Q", iv_bytes)[0]
    k0, k1 = struct.unpack(">2Q", key)
    m_pad = message + bytes(16 - len(message))
    m0, m1 = struct.unpack(">2Q", m_pad)
    st = [iv, k0, k1, m0, m1]
    _permutation(st, 12)
    t0 = st[3] ^ k0
    t1 = st[4] ^ k1
    return struct.pack(">2Q", t0, t1)[:tag_len]


class AsconPrfShortCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._tag_len = int(counter) if 1 <= counter <= 16 else 16
        self._variant = variant or "Ascon-PrfShort"

    def digest(self, data: bytes) -> bytes:
        return ascon_prfshort(self._key, data, tag_len=self._tag_len)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
