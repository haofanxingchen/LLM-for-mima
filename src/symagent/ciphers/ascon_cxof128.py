"""NIST SP 800-232 (2025) Finalized Ascon-CXOF128 (Customizable Little-Endian XOF).

Completes 4/4 coverage of the finalized NIST SP 800-232 Lightweight Cryptography Standard
(alongside Ascon-AEAD128, Ascon-Hash256, and Ascon-XOF128):
- 320-bit state, 64-bit rate (r = 8 bytes), 256-bit capacity, arbitrary output length
- Official little-endian 64-bit IV: 0x0000080000CC0004 (v=4, a=12, b=12, t=0, r=8B)
- Absorbs 64-bit little-endian customization bit-length (8*|Z|) followed by pad(Z, 64)
  (max |Z| <= 256 bytes) before absorbing pad(M, 64).
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .ascon import _permutation

ASCON_CXOF128_SP800_232_IV = 0x0000080000CC0004


def _pad_le8(data: bytes) -> bytes:
    out = bytearray(data)
    out.append(0x01)
    while len(out) % 8 != 0:
        out.append(0x00)
    return bytes(out)


def ascon_cxof128_sp800_232(data: bytes, customization: bytes = b"", out_len: int = 32) -> bytes:
    """Compute ``out_len`` bytes of NIST SP 800-232 §5.3 Ascon-CXOF128."""
    if len(customization) > 256:
        raise ValueError("Ascon-CXOF128 customization string must be <= 256 bytes (2048 bits)")
    if out_len < 0:
        raise ValueError("Ascon-CXOF128 output length must be non-negative")
    st: List[int] = [ASCON_CXOF128_SP800_232_IV, 0, 0, 0, 0]
    _permutation(st, 12)

    # Absorb Z0 = len(Z) in bits (64-bit LE), then padded customization Z
    st[0] ^= len(customization) * 8
    _permutation(st, 12)
    padded_z = _pad_le8(customization)
    for off in range(0, len(padded_z), 8):
        st[0] ^= struct.unpack_from("<Q", padded_z, off)[0]
        _permutation(st, 12)

    # Absorb padded message M
    padded_m = _pad_le8(data)
    for off in range(0, len(padded_m), 8):
        st[0] ^= struct.unpack_from("<Q", padded_m, off)[0]
        _permutation(st, 12)

    out = bytearray()
    while len(out) < out_len:
        out.extend(struct.pack("<Q", st[0]))
        if len(out) < out_len:
            _permutation(st, 12)
    return bytes(out[:out_len])


class AsconCxof128Hash:
    name = "Ascon-CXOF128"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.customization = bytes(nonce) if nonce else bytes(key)
        self.variant = variant or "Ascon-CXOF128-SP800-232"
        self.out_len = int(counter) if counter > 0 else 32

    def digest(self, data: bytes) -> bytes:
        return ascon_cxof128_sp800_232(data, customization=self.customization, out_len=self.out_len)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
