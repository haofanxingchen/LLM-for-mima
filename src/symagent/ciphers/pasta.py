"""Reference implementation of PASTA-3 (Dobraunig-Grassi-Helminger-Rechberger-Schofnegger-Walch, USENIX Security 2023).

FHE-friendly hybrid homomorphic encryption (HHE) transciphering stream cipher
over a prime field F_p (instantiated here over the 64-bit Goldilocks prime
p = 2^64 - 2^32 + 1 with two t=16-element branches, 3 rounds of Feistel square
S-box x_i <- x_i + x_{i-1}^2 + affine layers generated deterministically via
SHAKE128, and a final degree-3 cube layer).
"""

from __future__ import annotations

import hashlib
import struct
from typing import List, Optional, Tuple

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
BRANCH_T = 16


def _shake_field_elems(seed: bytes, count: int, p: int = GOLDILOCKS_P) -> List[int]:
    """Deterministically sample field elements in F_p via SHAKE128 (spec XOF)."""
    xof = hashlib.shake_128(seed)
    raw = xof.digest(count * 12 + 64)
    out: List[int] = []
    pos = 0
    while len(out) < count:
        if pos + 8 > len(raw):
            raw = hashlib.shake_128(seed + len(out).to_bytes(4, "little")).digest(count * 12)
            pos = 0
        v = int.from_bytes(raw[pos : pos + 8], "little")
        pos += 8
        if v < p:
            out.append(v)
    return out


def _feistel_square(vec: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    """PASTA low-multiplicative-depth quadratic Feistel S-box: y_0=x_0, y_i=x_i + x_{i-1}^2."""
    out = [vec[0] % p]
    for i in range(1, len(vec)):
        out.append((vec[i] + vec[i - 1] * vec[i - 1]) % p)
    return out


def _cube_layer(vec: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    """PASTA final round x^3 power layer (multiplicative depth 2)."""
    return [pow(x, 3, p) for x in vec]


def _mix_branches(left: List[int], right: List[int], p: int = GOLDILOCKS_P) -> Tuple[List[int], List[int]]:
    """PASTA branch mixing: L' = 2L + R, R' = L + 2R (invertible over F_p)."""
    nl = [(2 * l + r) % p for l, r in zip(left, right)]
    nr = [(l + 2 * r) % p for l, r in zip(left, right)]
    return nl, nr


def _affine_step(vec: List[int], seed: bytes, p: int = GOLDILOCKS_P) -> List[int]:
    """Apply deterministic MDS-like Toeplitz/companion affine layer M*v + c over F_p."""
    t = len(vec)
    elems = _shake_field_elems(seed, 2 * t, p)
    row, const = elems[:t], elems[t:]
    # Companion/circulant linear transform: y_i = sum_j row[(i+j)%t] * vec[j] + const[i]
    out: List[int] = []
    for i in range(t):
        acc = const[i]
        for j in range(t):
            acc = (acc + row[(i + j) % t] * vec[j]) % p
        out.append(acc)
    return out


def pasta3_keystream_block(key: bytes, nonce: bytes, block_counter: int = 0) -> bytes:
    """Generate one 128-byte (16 x 64-bit F_p elements) PASTA-3 keystream block."""
    if len(key) not in (16, 32):
        raise ValueError("PASTA-3 key must be 16 or 32 bytes")
    # Expand master key into two t-element F_p vectors (L, R)
    init_elems = _shake_field_elems(b"PASTA3-KEY|" + key, 2 * BRANCH_T)
    left = init_elems[:BRANCH_T]
    right = init_elems[BRANCH_T:]
    base_seed = b"PASTA3-RND|" + nonce + block_counter.to_bytes(8, "little")

    # 3 rounds: 2 Feistel-square rounds + 1 final cube round (PASTA-3, multiplicative depth 4)
    for r in range(3):
        left = _affine_step(left, base_seed + bytes([r, 0]))
        right = _affine_step(right, base_seed + bytes([r, 1]))
        left, right = _mix_branches(left, right)
        if r < 2:
            left = _feistel_square(left)
            right = _feistel_square(right)
        else:
            left = _cube_layer(left)
            right = _cube_layer(right)
    # Final affine whitening + truncation to left branch (16 F_p elements = 128 bytes)
    left = _affine_step(left, base_seed + b"\x03\x00")
    right = _affine_step(right, base_seed + b"\x03\x01")
    left, _ = _mix_branches(left, right)
    return struct.pack(f"<{BRANCH_T}Q", *left)


class PastaCipher:
    """USENIX Security 2023 PASTA-3 FHE-friendly prime-field stream cipher adapter."""

    block_bytes = 128

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) not in (16, 32):
            raise ValueError("PASTA-3 key must be 16 or 32 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.nonce = nonce if nonce else bytes(16)
        self.variant = variant or "PASTA-3"
        self.counter = counter

    def keystream(self, length: int) -> bytes:
        out = bytearray()
        ctr = self.counter
        while len(out) < length:
            out.extend(pasta3_keystream_block(self.key, self.nonce, ctr))
            ctr += 1
        return bytes(out[:length])

    def encrypt_bytes(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
