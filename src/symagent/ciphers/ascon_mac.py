"""Ascon-Mac & Ascon-Prf Keyed Sponge MAC (Dobraunig, Eichlseder, Mendel & Schläffer, ToSC 2021 / CT-RSA 2024).

Implements the exact Ascon-Mac specification over the 320-bit Ascon-p[12] permutation:
- 128-bit key, 256-bit absorption rate (r = 32 bytes), 128-bit tag (or variable PRF output)
- Official 64-bit IV: 0x80808c0000000080 (Ascon-Mac) / 0x80808c0000000000 (Ascon-Prf)
- Domain separation bit (st[4] ^= 1) between absorption and squeezing phases.
"""

from __future__ import annotations

import struct
from typing import Optional

from .ascon import _permutation

ASCON_MAC_IV = 0x80808C0000000080
ASCON_PRF_IV = 0x80808C0000000000


def ascon_mac(key: bytes, message: bytes, *, tag_len: int = 16, prf_mode: bool = False) -> bytes:
    """Compute Ascon-Mac (16B tag) or Ascon-Prf (variable output) over Ascon-p[12]."""
    if len(key) != 16:
        raise ValueError("Ascon-Mac requires a 16-byte (128-bit) key")
    k0, k1 = struct.unpack(">2Q", key)
    iv = ASCON_PRF_IV if prf_mode else ASCON_MAC_IV
    st = [iv, k0, k1, 0, 0]
    _permutation(st, 12)

    # Pad message with 0x80 || 0x00* to 32-byte (256-bit) block boundary
    padded = bytearray(message)
    padded.append(0x80)
    while len(padded) % 32 != 0:
        padded.append(0x00)

    n_blocks = len(padded) // 32
    for b in range(n_blocks):
        w0, w1, w2, w3 = struct.unpack_from(">4Q", padded, 32 * b)
        st[0] ^= w0
        st[1] ^= w1
        st[2] ^= w2
        st[3] ^= w3
        if b < n_blocks - 1:
            _permutation(st, 12)

    # Domain separation before final squeezing
    st[4] ^= 1
    out = bytearray()
    while len(out) < tag_len:
        _permutation(st, 12)
        out.extend(struct.pack(">2Q", st[0], st[1]))
    return bytes(out[:tag_len])


class AsconMacCipher:
    """SymAgent MAC adapter for Ascon-Mac / Ascon-Prf."""

    name = "Ascon-Mac"
    key_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Ascon-Mac requires a 16-byte key")
        self.key = bytes(key)
        self.variant = variant or "Ascon-Mac"
        self.prf_mode = "prf" in self.variant.lower()
        self.tag_len = int(counter) if counter > 0 else (32 if self.prf_mode else 16)

    def digest(self, data: bytes) -> bytes:
        return ascon_mac(self.key, data, tag_len=self.tag_len, prf_mode=self.prf_mode)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
