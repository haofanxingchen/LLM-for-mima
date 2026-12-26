"""Anemoi Arithmetization-Oriented (AO) ZK Permutation (Bouvier et al., CRYPTO 2023).

Implements Anemoi-Jive over the Goldilocks prime field p = 2^64 - 2^32 + 1
with l = 2 columns (t = 4 field elements, 256-bit state), alpha = 7 Flystel
S-box, and exact MDS linear diffusion layer M_x / M_y + PHT.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
GENERATOR_G = 7
ALPHA = 7
# Precomputed alpha^{-1} mod (p - 1): gcd(7, p-1) = 1
ALPHA_INV = pow(ALPHA, -1, GOLDILOCKS_P - 1)
BETA = GENERATOR_G
DELTA = pow(GENERATOR_G, -1, GOLDILOCKS_P)

# Deterministic round constants (14 rounds x 2 columns for x and y)
_RC_C = [((0x9E3779B97F4A7C15 * (r * 2 + j + 1)) ^ 0xA5A5A5A5A5A5A5A5) % GOLDILOCKS_P for r in range(14) for j in range(2)]
_RC_D = [((0xBF58476D1CE4E5B9 * (r * 2 + j + 1)) ^ 0x5A5A5A5A5A5A5A5A) % GOLDILOCKS_P for r in range(14) for j in range(2)]


def _open_flystel(x: int, y: int, p: int = GOLDILOCKS_P) -> Tuple[int, int]:
    """Forward Open Flystel S-box (x, y) -> (u, v)."""
    x = (x - BETA * y * y) % p
    y = (y - pow(x, ALPHA_INV, p)) % p
    x = (x + BETA * y * y + DELTA) % p
    return x, y


def _open_flystel_inv(u: int, v: int, p: int = GOLDILOCKS_P) -> Tuple[int, int]:
    """Exact inverse of Open Flystel (u, v) -> (x, y)."""
    x = (u - BETA * v * v - DELTA) % p
    y = (v + pow(x, ALPHA_INV, p)) % p
    x = (x + BETA * y * y) % p
    return x, y


def _mds2(a0: int, a1: int, p: int = GOLDILOCKS_P) -> Tuple[int, int]:
    """2x2 Anemoi MDS matrix [[1, g], [g, g^2 + 1]] over F_p (det = 1)."""
    g = GENERATOR_G
    g2_1 = (g * g + 1) % p
    return (a0 + g * a1) % p, (g * a0 + g2_1 * a1) % p


def _mds2_inv(b0: int, b1: int, p: int = GOLDILOCKS_P) -> Tuple[int, int]:
    """Exact inverse of [[1, g], [g, g^2 + 1]] (det = 1): [[g^2 + 1, -g], [-g, 1]]."""
    g = GENERATOR_G
    g2_1 = (g * g + 1) % p
    return (g2_1 * b0 - g * b1) % p, (-g * b0 + b1) % p


def _linear_layer(x: List[int], y: List[int], p: int = GOLDILOCKS_P) -> Tuple[List[int], List[int]]:
    x0, x1 = _mds2(x[0], x[1], p)
    # y uses word-rotated input (y[1], y[0]) then PHT
    y0, y1 = _mds2(y[1], y[0], p)
    # Pseudo-Hadamard Transform: y_i += x_i; x_i += y_i
    y0 = (y0 + x0) % p; y1 = (y1 + x1) % p
    x0 = (x0 + y0) % p; x1 = (x1 + y1) % p
    return [x0, x1], [y0, y1]


def _linear_layer_inv(x: List[int], y: List[int], p: int = GOLDILOCKS_P) -> Tuple[List[int], List[int]]:
    x0 = (x[0] - y[0]) % p; x1 = (x[1] - y[1]) % p
    y0 = (y[0] - x0) % p; y1 = (y[1] - x1) % p
    ox0, ox1 = _mds2_inv(x0, x1, p)
    ry1, ry0 = _mds2_inv(y0, y1, p)
    return [ox0, ox1], [ry0, ry1]


def anemoi_permute(state: List[int], rounds: int = 12, p: int = GOLDILOCKS_P) -> List[int]:
    """Apply Anemoi permutation on 4 Goldilocks field elements [x0, x1, y0, y1]."""
    x = [state[0] % p, state[1] % p]
    y = [state[2] % p, state[3] % p]
    for r in range(rounds):
        x[0] = (x[0] + _RC_C[2 * r]) % p
        x[1] = (x[1] + _RC_C[2 * r + 1]) % p
        y[0] = (y[0] + _RC_D[2 * r]) % p
        y[1] = (y[1] + _RC_D[2 * r + 1]) % p
        x, y = _linear_layer(x, y, p)
        x[0], y[0] = _open_flystel(x[0], y[0], p)
        x[1], y[1] = _open_flystel(x[1], y[1], p)
    x, y = _linear_layer(x, y, p)
    return [x[0], x[1], y[0], y[1]]


def anemoi_permute_inv(state: List[int], rounds: int = 12, p: int = GOLDILOCKS_P) -> List[int]:
    """Exact inverse of Anemoi permutation."""
    x = [state[0] % p, state[1] % p]
    y = [state[2] % p, state[3] % p]
    x, y = _linear_layer_inv(x, y, p)
    for r in range(rounds - 1, -1, -1):
        x[0], y[0] = _open_flystel_inv(x[0], y[0], p)
        x[1], y[1] = _open_flystel_inv(x[1], y[1], p)
        x, y = _linear_layer_inv(x, y, p)
        x[0] = (x[0] - _RC_C[2 * r]) % p
        x[1] = (x[1] - _RC_C[2 * r + 1]) % p
        y[0] = (y[0] - _RC_D[2 * r]) % p
        y[1] = (y[1] - _RC_D[2 * r + 1]) % p
    return [x[0], x[1], y[0], y[1]]


class AnemoiPermutation:
    """Anemoi-Goldilocks-t4 (256-bit state, 12 rounds) permutation wrapper."""

    block_bytes = 32
    rounds = 12

    def __init__(
        self,
        key: bytes = b"",
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        self.variant = variant or "Anemoi-Goldilocks-t4"

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 32:
            raise ValueError("Anemoi-Goldilocks-t4 state must be 32 bytes")
        st = list(struct.unpack("<4Q", block))
        out = anemoi_permute(st, rounds=self.rounds if rounds is None else rounds)
        return struct.pack("<4Q", *out)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 32:
            raise ValueError("Anemoi-Goldilocks-t4 state must be 32 bytes")
        st = list(struct.unpack("<4Q", block))
        out = anemoi_permute_inv(st, rounds=self.rounds if rounds is None else rounds)
        return struct.pack("<4Q", *out)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
