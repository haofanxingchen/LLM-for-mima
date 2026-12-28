"""PRINTcipher-48 lightweight 48-bit block cipher (Knudsen, Leander, Poschmann & Robshaw, CHES 2010).

Historic birthplace of Invariant Subspace Cryptanalysis (Leander, Abdelraheem,
AlKhzaimi & Zenner, CRYPTO 2011): weak keys allow an affine subspace to propagate
invariantly through all 48 rounds!
- 48-bit block (6 bytes), 80-bit key (48-bit sk1 + 32-bit sk2), 48 rounds
- 3-bit S-box (0,1,3,6,7,4,5,2), bit permutation P(i) = (3*i) mod 47 (P(47)=47),
  6-bit LFSR round constants, and keyed 3-bit local permutations controlled by sk2.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

SBOX3 = (0, 1, 3, 6, 7, 4, 5, 2)
INV_SBOX3 = tuple(SBOX3.index(i) for i in range(8))

# Keyed 3-bit permutation patterns for 2-bit selector a1||a0 acting on (c2, c1, c0) -> bit positions (2, 1, 0)
_KEYED_PERM3 = (
    (2, 1, 0),  # 00: c2 || c1 || c0
    (1, 2, 0),  # 01: c1 || c2 || c0
    (2, 0, 1),  # 10: c2 || c0 || c1
    (0, 1, 2),  # 11: c0 || c1 || c2
)


def _build_rc48() -> Tuple[int, ...]:
    """6-bit LFSR round constants for PRINTcipher-48 (x^6 + x + 1, init 0 -> shift in (1 ^ b5 ^ b4)? Spec: t = 1 ^ b5 ^ b4)."""
    # Official CHES 2010 PRINTcipher-48 6-bit LFSR: init RC = 0, step: new_bit = 1 ^ bit5 ^ bit4, shift left into bit0
    rc = 0
    out = []
    for _ in range(48):
        fb = 1 ^ ((rc >> 5) & 1) ^ ((rc >> 4) & 1)
        rc = ((rc << 1) | fb) & 0x3F
        out.append(rc)
    return tuple(out)


RC48 = _build_rc48()
PERM48 = tuple((3 * i) % 47 for i in range(47)) + (47,)
INV_PERM48 = tuple(PERM48.index(i) for i in range(48))


def _apply_perm48(state: int, perm: Tuple[int, ...]) -> int:
    out = 0
    for i in range(48):
        if (state >> i) & 1:
            out |= 1 << perm[i]
    return out


def _apply_keyed_perm3(state: int, sk2: int, inverse: bool = False) -> int:
    """Apply 16 parallel keyed 3-bit permutations controlled by 32-bit sk2 (2 bits per 3-bit box)."""
    out = 0
    for box in range(16):
        sel = (sk2 >> (2 * box)) & 0x3
        # Note all 4 patterns in _KEYED_PERM3 are involutions!
        p = _KEYED_PERM3[sel]
        nib = (state >> (3 * box)) & 0x7
        # c2 = bit 2, c1 = bit 1, c0 = bit 0 -> output bit 2 gets input bit p[0], bit 1 gets p[1], bit 0 gets p[2]
        if not inverse:
            y = (((nib >> p[0]) & 1) << 2) | (((nib >> p[1]) & 1) << 1) | ((nib >> p[2]) & 1)
        else:
            # Since every pattern in _KEYED_PERM3 is a transposition or identity, inverse == forward
            y = (((nib >> p[0]) & 1) << 2) | (((nib >> p[1]) & 1) << 1) | ((nib >> p[2]) & 1)
        out |= y << (3 * box)
    return out


def _apply_sbox_layer(state: int, sbox: Tuple[int, ...]) -> int:
    out = 0
    for box in range(16):
        out |= sbox[(state >> (3 * box)) & 0x7] << (3 * box)
    return out


class PrintCipher:
    """PRINTcipher-48 lightweight 48-bit block cipher (CHES 2010)."""

    block_bytes = 6
    key_bytes = 10

    def __init__(self, key: bytes, variant: Optional[str] = None, rounds: int = 48):
        if len(key) != 10:
            raise ValueError("PRINTcipher-48 requires a 10-byte (80-bit) key")
        self.key = key
        self.rounds = rounds
        self.variant = variant or "PRINTcipher-48"
        # sk1 = upper 48 bits (first 6 bytes), sk2 = lower 32 bits (last 4 bytes)
        self.sk1 = int.from_bytes(key[:6], "big")
        self.sk2 = int.from_bytes(key[6:10], "big")

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 6:
            raise ValueError("PRINTcipher-48 block must be 6 bytes")
        s = int.from_bytes(block, "big")
        for r in range(self.rounds):
            s ^= self.sk1
            s = _apply_perm48(s, PERM48)
            s ^= RC48[r]
            s = _apply_keyed_perm3(s, self.sk2, inverse=False)
            s = _apply_sbox_layer(s, SBOX3)
        return s.to_bytes(6, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 6:
            raise ValueError("PRINTcipher-48 block must be 6 bytes")
        s = int.from_bytes(block, "big")
        for r in range(self.rounds - 1, -1, -1):
            s = _apply_sbox_layer(s, INV_SBOX3)
            s = _apply_keyed_perm3(s, self.sk2, inverse=True)
            s ^= RC48[r]
            s = _apply_perm48(s, INV_PERM48)
            s ^= self.sk1
        return s.to_bytes(6, "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 6]) for i in range(0, len(raw), 6)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 6]) for i in range(0, len(raw), 6)).hex()
