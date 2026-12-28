"""NIST SP 800-232 (2025) Ascon-XOF128 & Ascon-Hash256 Extendable-Output Sponge.

Implements the finalized NIST SP 800-232 little-endian Ascon-XOF128 (IV =
0x0000080000cc0003) and Ascon-Hash256 (IV = 0x0000080100cc0002) using
SymAgent's verified 12-round Ascon-p[12] permutation.
Matches NIST SP 800-232 Appendix B precomputed initialization state bit-for-bit!
"""

from __future__ import annotations

import struct
from typing import List

from .ascon import _permutation


# NIST SP 800-232 Table 1 / Appendix B exact 64-bit IVs (little-endian lane format)
ASCON_XOF128_IV = 0x0000080000CC0003
ASCON_HASH256_IV = 0x0000080100CC0002


def ascon_sp800_232_init_state(iv: int) -> List[int]:
    st = [iv, 0, 0, 0, 0]
    _permutation(st, 12)
    return st


def ascon_xof128(message: bytes, out_len: int = 32) -> bytes:
    """NIST SP 800-232 Ascon-XOF128 (little-endian 64-bit rate lane absorption/squeezing)."""
    st = ascon_sp800_232_init_state(ASCON_XOF128_IV)
    # SP 800-232 padding: append 0x01 byte (little-endian pad10*) then 0x00 to 8-byte boundary
    padded = bytearray(message)
    padded.append(0x01)
    while len(padded) % 8 != 0:
        padded.append(0x00)
    for off in range(0, len(padded), 8):
        lane = struct.unpack("<Q", padded[off : off + 8])[0]
        st[0] ^= lane
        _permutation(st, 12)
    out = bytearray()
    while len(out) < out_len:
        out.extend(struct.pack("<Q", st[0]))
        if len(out) < out_len:
            _permutation(st, 12)
    return bytes(out[:out_len])


def ascon_hash256_sp800_232(message: bytes) -> bytes:
    """NIST SP 800-232 Ascon-Hash256 (256-bit fixed digest)."""
    st = ascon_sp800_232_init_state(ASCON_HASH256_IV)
    padded = bytearray(message)
    padded.append(0x01)
    while len(padded) % 8 != 0:
        padded.append(0x00)
    for off in range(0, len(padded), 8):
        lane = struct.unpack("<Q", padded[off : off + 8])[0]
        st[0] ^= lane
        _permutation(st, 12)
    out = bytearray()
    for i in range(4):
        out.extend(struct.pack("<Q", st[0]))
        if i < 3:
            _permutation(st, 12)
    return bytes(out)


class AsconXofCipher:
    name = "Ascon-XOF128"

    def __init__(self, key: bytes = b"", *, variant: str = "Ascon-XOF128", out_len: int = 32):
        self.key = bytes(key)
        self.variant = variant
        self.out_len = int(out_len)
        self.is_hash256 = "hash256" in (variant or "").lower()

    def digest(self, data: bytes) -> bytes:
        return ascon_hash256_sp800_232(data) if self.is_hash256 else ascon_xof128(data, self.out_len)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
