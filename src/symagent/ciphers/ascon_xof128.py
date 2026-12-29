"""NIST SP 800-232 (2025) Finalized Ascon-XOF128 (Little-Endian Sponge XOF).

Implements the finalized NIST SP 800-232 Section 5.2 Ascon-XOF128 standard:
- 320-bit state, 64-bit rate (r = 8 bytes), 256-bit capacity, arbitrary output length
- Official little-endian 64-bit IV: 0x0000080000CC0003 (a=12, b=12)
- Little-endian lane packing and 0x01 || 0x00* padding.
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .ascon import _permutation

ASCON_XOF128_SP800_232_IV = 0x0000080000CC0003


def _pad_le8(data: bytes) -> bytes:
    out = bytearray(data)
    out.append(0x01)
    while len(out) % 8 != 0:
        out.append(0x00)
    return bytes(out)


def ascon_xof128_sp800_232(data: bytes, out_len: int = 32) -> bytes:
    """Compute ``out_len`` bytes of NIST SP 800-232 Ascon-XOF128 output."""
    if out_len < 0:
        raise ValueError("Ascon-XOF128 output length must be non-negative")
    st: List[int] = [ASCON_XOF128_SP800_232_IV, 0, 0, 0, 0]
    _permutation(st, 12)
    padded = _pad_le8(data)
    for off in range(0, len(padded), 8):
        st[0] ^= struct.unpack_from("<Q", padded, off)[0]
        _permutation(st, 12)
    out = bytearray()
    while len(out) < out_len:
        out.extend(struct.pack("<Q", st[0]))
        if len(out) < out_len:
            _permutation(st, 12)
    return bytes(out[:out_len])


class AsconXof128Hash:
    name = "Ascon-XOF128"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.variant = variant or "Ascon-XOF128-SP800-232"
        self.out_len = int(counter) if counter > 0 else 32

    def digest(self, data: bytes) -> bytes:
        return ascon_xof128_sp800_232(data, out_len=self.out_len)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
