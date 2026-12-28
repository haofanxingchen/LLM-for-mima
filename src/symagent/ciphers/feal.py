"""FEAL-4 & FEAL-8 block cipher reference implementation (Shimizu & Miyaguchi, EUROCRYPT 1987).

Historic birthplace of Differential Cryptanalysis (Biham & Shamir, CRYPTO 1990 /
FSE 1991) and Linear Cryptanalysis (Matsui & Yamagishi, EUROCRYPT 1992):
- 64-bit block, 64-bit key, N = 4 (FEAL-4) or N = 8 (FEAL-8) Feistel rounds
- Byte-oriented S0 / S1 modular-addition + 2-bit left-rotation round function.
"""
from __future__ import annotations

from typing import List, Optional


def _rot2(x: int) -> int:
    x &= 0xFF
    return ((x << 2) | (x >> 6)) & 0xFF


def _s0(a: int, b: int) -> int:
    return _rot2((a + b) & 0xFF)


def _s1(a: int, b: int) -> int:
    return _rot2((a + b + 1) & 0xFF)


def _f(alpha: int, beta: int) -> int:
    """FEAL round function f(alpha: 32-bit, beta: 16-bit) -> 32-bit."""
    a0 = (alpha >> 24) & 0xFF
    a1 = (alpha >> 16) & 0xFF
    a2 = (alpha >> 8) & 0xFF
    a3 = alpha & 0xFF
    b0 = (beta >> 8) & 0xFF
    b1 = beta & 0xFF
    f1 = a1 ^ b0 ^ a0
    f2 = a2 ^ b1 ^ a3
    f1 = _s1(f1, f2)
    f2 = _s0(f2, f1)
    f0 = _s0(a0, f1)
    f3 = _s1(a3, f2)
    return (f0 << 24) | (f1 << 16) | (f2 << 8) | f3


def _fk(alpha: int, beta: int) -> int:
    """FEAL key-schedule function f_K(alpha: 32-bit, beta: 32-bit) -> 32-bit."""
    a0 = (alpha >> 24) & 0xFF
    a1 = (alpha >> 16) & 0xFF
    a2 = (alpha >> 8) & 0xFF
    a3 = alpha & 0xFF
    b0 = (beta >> 24) & 0xFF
    b1 = (beta >> 16) & 0xFF
    b2 = (beta >> 8) & 0xFF
    b3 = beta & 0xFF
    fk1 = _s1(a1 ^ a0, a2 ^ a3 ^ b0)
    fk2 = _s0(a2 ^ a3, fk1 ^ b1)
    fk0 = _s0(a0, fk1 ^ b2)
    fk3 = _s1(a3, fk2 ^ b3)
    return (fk0 << 24) | (fk1 << 16) | (fk2 << 8) | fk3


def feal_key_schedule(key: bytes, rounds: int = 8) -> List[int]:
    """Generate N + 8 16-bit subkeys K_0 .. K_{N+7} for FEAL-N (N=4 or 8)."""
    a = int.from_bytes(key[:4], "big")
    b = int.from_bytes(key[4:8], "big")
    d = 0
    subkeys: List[int] = []
    # Need (rounds // 2) + 4 iterations of f_K, each yielding two 16-bit subkeys
    steps = (rounds // 2) + 4
    for _ in range(steps):
        u = _fk(a, b ^ d)
        subkeys.append((u >> 16) & 0xFFFF)
        subkeys.append(u & 0xFFFF)
        d = a
        a = b
        b = u
    return subkeys


class FealCipher:
    """FEAL-8 and FEAL-4 64-bit Feistel block ciphers (Shimizu & Miyaguchi 1987)."""

    block_bytes = 8
    key_bytes = 8

    def __init__(self, key: bytes, variant: Optional[str] = None, rounds: Optional[int] = None):
        if len(key) != 8:
            raise ValueError("FEAL requires an 8-byte (64-bit) key")
        v = (variant or "FEAL-8").upper()
        if rounds is None:
            rounds = 4 if "4" in v else 8
        self.key = key
        self.rounds = rounds
        self.variant = variant or f"FEAL-{rounds}"
        self.k = feal_key_schedule(key, rounds)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("FEAL block must be 8 bytes")
        n = self.rounds
        k = self.k
        left = int.from_bytes(block[:4], "big")
        right = int.from_bytes(block[4:], "big")
        # Initial whitening (K_N..K_{N+3})
        k_in_l = (k[n] << 16) | k[n + 1]
        k_in_r = (k[n + 2] << 16) | k[n + 3]
        left ^= k_in_l
        right ^= k_in_r
        right ^= left
        for r in range(n):
            new_r = left ^ _f(right, k[r])
            left, right = right, new_r
        # Swap back & undo pre-round XOR, then final whitening (K_{N+4}..K_{N+7})
        left, right = right, left
        right ^= left
        k_out_l = (k[n + 4] << 16) | k[n + 5]
        k_out_r = (k[n + 6] << 16) | k[n + 7]
        left ^= k_out_l
        right ^= k_out_r
        return left.to_bytes(4, "big") + right.to_bytes(4, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("FEAL block must be 8 bytes")
        n = self.rounds
        k = self.k
        left = int.from_bytes(block[:4], "big")
        right = int.from_bytes(block[4:], "big")
        k_out_l = (k[n + 4] << 16) | k[n + 5]
        k_out_r = (k[n + 6] << 16) | k[n + 7]
        left ^= k_out_l
        right ^= k_out_r
        right ^= left
        for r in range(n - 1, -1, -1):
            new_r = left ^ _f(right, k[r])
            left, right = right, new_r
        left, right = right, left
        right ^= left
        k_in_l = (k[n] << 16) | k[n + 1]
        k_in_r = (k[n + 2] << 16) | k[n + 3]
        left ^= k_in_l
        right ^= k_in_r
        return left.to_bytes(4, "big") + right.to_bytes(4, "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
