"""TurboSHAKE128 and TurboSHAKE256 (IETF RFC 9861 / IRTF CFRG).

12-round reduced Keccak-p[1600, 12] extendable-output functions (XOFs)
designed by the Keccak team for high-speed hashing with 128/256-bit security.
"""

from __future__ import annotations

import struct
from typing import List, Optional

MASK64 = (1 << 64) - 1

# Last 12 round constants of Keccak-p[1600, 24] (indices 12..23)
KECCAK_RC_12 = (
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

ROT_OFFSETS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64 if n else (x & MASK64)


def keccak_p1600(state: List[int], rounds: int = 12) -> List[int]:
    """Apply the last `rounds` rounds of Keccak-p[1600, 24] (default 12 for TurboSHAKE)."""
    a = [x & MASK64 for x in state]
    start = 12 - rounds
    for r in range(max(0, start), 12):
        # Theta
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        # Rho & Pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(a[x + 5 * y], ROT_OFFSETS[x][y])
        # Chi
        for y in range(5):
            base = 5 * y
            for x in range(5):
                a[base + x] = b[base + x] ^ ((~b[base + ((x + 1) % 5)] & MASK64) & b[base + ((x + 2) % 5)])
        # Iota
        a[0] ^= KECCAK_RC_12[r]
    return a


def turboshake(data: bytes, *, capacity_bits: int = 256, domain_sep: int = 0x1F, out_len: int = 32) -> bytes:
    """Compute TurboSHAKE128 (capacity=256) or TurboSHAKE256 (capacity=512)."""
    rate_bytes = (1600 - capacity_bits) // 8
    state = [0] * 25
    # Absorb full blocks
    offset = 0
    while offset + rate_bytes <= len(data):
        block = data[offset : offset + rate_bytes]
        for i in range(rate_bytes // 8):
            state[i] ^= struct.unpack_from("<Q", block, i * 8)[0]
        state = keccak_p1600(state, 12)
        offset += rate_bytes
    # Pad final block with domain separation byte + pad10*1
    rem = bytearray(data[offset:])
    rem.append(domain_sep & 0xFF)
    rem.extend(b"\x00" * (rate_bytes - len(rem)))
    rem[-1] ^= 0x80
    for i in range(rate_bytes // 8):
        state[i] ^= struct.unpack_from("<Q", rem, i * 8)[0]
    state = keccak_p1600(state, 12)
    # Squeeze
    out = bytearray()
    while len(out) < out_len:
        for i in range(rate_bytes // 8):
            out.extend(struct.pack("<Q", state[i]))
            if len(out) >= out_len:
                break
        if len(out) < out_len:
            state = keccak_p1600(state, 12)
    return bytes(out[:out_len])


class TurboShakeHash:
    """TurboSHAKE128 / TurboSHAKE256 XOF compatible with SymAgent KAT verifier."""

    def __init__(
        self,
        key: bytes = b"",
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        v = (variant or "TurboSHAKE128").upper()
        self.variant = variant or "TurboSHAKE128"
        self.capacity_bits = 512 if "256" in v else 256
        self.out_len = 64 if "256" in v else 32
        self.domain_sep = 0x1F

    def digest(self, data: bytes, out_len: Optional[int] = None) -> bytes:
        return turboshake(
            data,
            capacity_bits=self.capacity_bits,
            domain_sep=self.domain_sep,
            out_len=out_len or self.out_len,
        )

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
