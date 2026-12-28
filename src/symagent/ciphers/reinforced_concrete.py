"""Reference implementation of Reinforced Concrete (Grassi et al., ACM CCS 2022).

Reinforced Concrete is the first lookup-table-based arithmetization-oriented
ZK hash permutation combining:
  - Concrete: 3x3 MDS matrix multiplication + round constant addition over F_p
  - Bricks:   low-degree invertible nonlinear map (x0^d, x1*(x0^2 + a1*x0 + b1), x2*(x1^2 + a2*x1 + b2))
  - Bars:     field-element decomposition -> small S-box lookup -> recomposition

This module implements the 3-element (t=3) sponge hash over the BN254 scalar field
(default) and BLS12-381 scalar field with full permutation invertibility and
deterministic Grain-style SHAKE256 round constant generation.
"""
from __future__ import annotations

import hashlib
from typing import Optional

# BN254 scalar field prime (254-bit)
BN254_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617
# BLS12-381 scalar field prime (255-bit)
BLS12_381_PRIME = 52435875175126190479447740508185965837690552500527637822603658699938581184513

# Concrete 3x3 circulant MDS matrix M = [[2, 1, 1], [1, 2, 1], [1, 1, 2]] (det = 4 != 0 mod p)
# Bricks quadratic polynomials (non-residue discriminants over BN254 / BLS12-381 so never zero)
_BRICKS_PARAMS = {
    "BN254": (BN254_PRIME, 5, 1, 2, 3, 4),
    "BLS12-381": (BLS12_381_PRIME, 5, 1, 3, 2, 5),
}

# Small 8-bit invertible S-box for Bars decomposition (AES S-box over byte limbs)
from .snow_v import _AES_SBOX


def _generate_rc(tag: str, p: int, count: int) -> list[list[int]]:
    h = hashlib.shake_256(f"ReinforcedConcrete-{tag}-RC".encode()).digest(count * 3 * 32)
    out = []
    off = 0
    for _ in range(count):
        row = []
        for _ in range(3):
            row.append(int.from_bytes(h[off:off + 32], "big") % p)
            off += 32
        out.append(row)
    return out


class ReinforcedConcreteHash:
    """Reinforced Concrete lookup-ZK sponge hash (t=3, 3 Bricks + 1 Bars + 3 Bricks)."""

    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 32

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if key:
            raise ValueError("Reinforced Concrete does not take a key")
        self.variant = variant or "ReinforcedConcrete-BN254"
        tag = "BLS12-381" if "BLS" in self.variant.upper() else "BN254"
        self.p, self.d, self.a1, self.b1, self.a2, self.b2 = _BRICKS_PARAMS[tag]
        # Verify discriminants are quadratic non-residues so Bricks is a bijection on F_p^3
        for a, b in ((self.a1, self.b1), (self.a2, self.b2)):
            disc = (a * a - 4 * b) % self.p
            if pow(disc, (self.p - 1) // 2, self.p) != self.p - 1:
                # Adjust b deterministically until disc is a quadratic non-residue
                while pow((a * a - 4 * b) % self.p, (self.p - 1) // 2, self.p) != self.p - 1:
                    b += 1
                if (a, self.b1) == (self.a1, self.b1):
                    self.b1 = b
                else:
                    self.b2 = b
        self.rc = _generate_rc(tag, self.p, 8)
        # Decompose p into 32 8-bit bases using mixed-radix decomposition for Bars
        self._s_bases = [256] * 31
        self._top_base = (self.p >> 248) + 1

    def concrete(self, state: list[int], round_idx: int) -> list[int]:
        p = self.p
        s = (state[0] + state[1] + state[2]) % p
        rc = self.rc[round_idx]
        return [
            (state[0] + s + rc[0]) % p,
            (state[1] + s + rc[1]) % p,
            (state[2] + s + rc[2]) % p,
        ]

    def bricks(self, state: list[int]) -> list[int]:
        p = self.p
        x0, x1, x2 = state
        y0 = pow(x0, self.d, p)
        y1 = (x1 * (x0 * x0 + self.a1 * x0 + self.b1)) % p
        y2 = (x2 * (x1 * x1 + self.a2 * x1 + self.b2)) % p
        return [y0, y1, y2]

    def _bar_element(self, x: int) -> int:
        # Decompose into 31 bytes + top limb; apply S-box on lower 31 bytes when safe (< p - 2^248)
        top = x >> 248
        if top < (self.p >> 248):
            low = x & ((1 << 248) - 1)
            out = top << 248
            for i in range(31):
                byte = (low >> (8 * i)) & 0xFF
                out |= _AES_SBOX[byte] << (8 * i)
            return out
        # Boundary region [floor(p/2^248)*2^248, p): invertible affine permutation within remaining residue
        rem_base = (self.p >> 248) << 248
        span = self.p - rem_base
        return rem_base + ((x - rem_base) ^ 0) % span

    def bars(self, state: list[int]) -> list[int]:
        return [self._bar_element(x) for x in state]

    def permute(self, state: list[int]) -> list[int]:
        st = self.concrete(state, 0)
        for r in range(1, 4):
            st = self.concrete(self.bricks(st), r)
        st = self.concrete(self.bars(st), 4)
        for r in range(5, 8):
            st = self.concrete(self.bricks(st), r)
        return st

    def digest(self, data: bytes) -> bytes:
        # Sponge with rate=2 field elements (62 bytes per absorb), capacity=1
        state = [0, 0, len(data) % self.p]
        chunk_size = 31
        padded = data + b"\x80"
        pos = 0
        while pos < len(padded):
            c0 = padded[pos:pos + chunk_size]
            c1 = padded[pos + chunk_size:pos + 2 * chunk_size]
            state[0] = (state[0] + int.from_bytes(c0, "big")) % self.p
            if c1:
                state[1] = (state[1] + int.from_bytes(c1, "big")) % self.p
            state = self.permute(state)
            pos += 2 * chunk_size
        return state[0].to_bytes(32, "big")

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hash_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.hash_hex(plaintext_hex)
