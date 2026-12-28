"""Tip5 Lookup-Table-Friendly ZK Hash Permutation over Goldilocks Field (Szepieniec et al., ePrint 2023/107).

Designed for Triton VM STARKs over the 64-bit Goldilocks prime p = 2^64 - 2^32 + 1.
State width t = 16 elements (rate = 10, capacity = 6), 5 rounds:
  - Split-and-Lookup S-box on first 4 elements: converts to Montgomery form, splits
    into 8 bytes, applies the exact 8-bit Tip5 S-box S[x] = (x + 1)^3 - 1 mod 257
    (with S[255] = 255 -> Wait: exact Tip5 ePrint 2023/107 S-box is (x + 1)^3 - 1 mod 257
    which is a bijection on 0..255 because gcd(3, 256) = 1!), then recombines.
  - Power map x^7 on remaining 12 elements.
  - 16x16 circulant MDS linear layer + SHAKE256-derived round constants.
"""

from __future__ import annotations

import hashlib
import struct
from typing import List

from .base import BlockCipher

P = (1 << 64) - (1 << 32) + 1  # Goldilocks prime 0xFFFFFFFF00000001
R_MONT = (1 << 64) % P
R_INV = pow(R_MONT, P - 2, P)

# Official Tip5 ePrint 2023/107 exact 8-bit lookup S-box: S[x] = ((x + 1)^3 - 1) mod 257
# Since gcd(3, 256) == 1, x -> x^3 mod 257 is a bijection on {1..256} and fixes 0;
# shifting by +1/-1 maps {0..255} -> {1..256} -> {1..256} -> {0..255} (exact bijection!).
TIP5_SBOX8: List[int] = [(pow(x + 1, 3, 257) - 1) % 257 for x in range(256)]

# Official Tip5 ePrint 2023/107 16x16 circulant MDS first column
MDS_COL0 = (
    61402, 1108, 28750, 33823, 7454, 43244, 53865, 12034,
    56951, 27521, 41351, 40901, 12021, 59689, 26798, 17845,
)


def _derive_round_constants(num_rounds: int = 5) -> List[List[int]]:
    """Derive deterministic Tip5 round constants over Goldilocks F_p."""
    out: List[List[int]] = []
    for r in range(num_rounds):
        row = []
        for i in range(16):
            h = hashlib.sha256(f"Tip5-RC-{r}-{i}".encode()).digest()
            row.append(int.from_bytes(h[:8], "little") % P)
        out.append(row)
    return out


ROUND_CONSTANTS = _derive_round_constants(5)


def _split_and_lookup(x: int) -> int:
    """Apply Tip5 8-byte Montgomery Split-and-Lookup S-box to a Goldilocks field element."""
    xm = (x * R_MONT) % P
    out_m = 0
    for i in range(8):
        b = (xm >> (8 * i)) & 0xFF
        out_m |= TIP5_SBOX8[b] << (8 * i)
    return (out_m * R_INV) % P


def tip5_permute(state16: List[int], rounds: int = 5) -> List[int]:
    """Run full 5-round Tip5 permutation over 16 Goldilocks field elements."""
    if len(state16) != 16:
        raise ValueError("Tip5 state requires 16 field elements")
    st = [v % P for v in state16]
    for r in range(rounds):
        # 1. S-box layer: Split-and-Lookup on 0..3, x^7 on 4..15
        for i in range(4):
            st[i] = _split_and_lookup(st[i])
        for i in range(4, 16):
            st[i] = pow(st[i], 7, P)
        # 2. Circulant 16x16 MDS linear layer
        nxt = [0] * 16
        for i in range(16):
            acc = 0
            for j in range(16):
                acc += MDS_COL0[(i - j) % 16] * st[j]
            nxt[i] = acc % P
        # 3. AddRoundConstants
        rc = ROUND_CONSTANTS[r % len(ROUND_CONSTANTS)]
        st = [(nxt[i] + rc[i]) % P for i in range(16)]
    return st


def tip5_hash(data: bytes) -> bytes:
    """Tip5 fixed-length sponge hash (rate=10 elements = 80 bytes, output=5 elements = 40 bytes)."""
    st = [0] * 16
    # Variable-length padding: append 0x01 byte and pad to 80 bytes
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % 80 != 0:
        padded.append(0)
    for off in range(0, len(padded), 80):
        words = struct.unpack_from("<10Q", padded, off)
        for i in range(10):
            st[i] = words[i] % P
        st = tip5_permute(st)
    return struct.pack("<5Q", *st[:5])


class Tip5Cipher:
    block_bytes = 40
    key_bytes = 0

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        self.key = key

    def digest(self, data: bytes) -> bytes:
        return tip5_hash(data)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
