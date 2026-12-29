"""NIST SP 800-232 (2025) Finalized Ascon-Hash256 (Little-Endian Sponge Hash).

Implements the finalized NIST SP 800-232 Section 5.1 Ascon-Hash256 standard:
- 320-bit state, 64-bit rate (r = 8 bytes), 256-bit capacity, 256-bit digest
- Official little-endian 64-bit IV: 0x0000080100CC0002 (a=12, b=12)
- Little-endian lane packing and 0x01 || 0x00* padding (distinct from pre-standard
  big-endian Ascon-Hash v1.2).
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .ascon import _permutation

ASCON_HASH256_SP800_232_IV = 0x0000080100CC0002


def _pad_le8(data: bytes) -> bytes:
    out = bytearray(data)
    out.append(0x01)
    while len(out) % 8 != 0:
        out.append(0x00)
    return bytes(out)


def ascon_hash256_sp800_232(data: bytes) -> bytes:
    """Compute the 32-byte NIST SP 800-232 Ascon-Hash256 digest."""
    st: List[int] = [ASCON_HASH256_SP800_232_IV, 0, 0, 0, 0]
    _permutation(st, 12)
    padded = _pad_le8(data)
    for off in range(0, len(padded), 8):
        st[0] ^= struct.unpack_from("<Q", padded, off)[0]
        _permutation(st, 12)
    out = bytearray()
    for i in range(4):
        out.extend(struct.pack("<Q", st[0]))
        if i < 3:
            _permutation(st, 12)
    return bytes(out)


class AsconHash256Hash:
    name = "Ascon-Hash256"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.variant = variant or "Ascon-Hash256-SP800-232"

    def digest(self, data: bytes) -> bytes:
        return ascon_hash256_sp800_232(data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
