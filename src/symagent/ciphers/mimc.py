"""MiMC arithmetization-oriented cipher & permutation (Albrecht et al., ASIACRYPT 2016).

Implements:
- MiMC-p/p over the BN254 scalar prime field p (d = 7, 91 rounds, SHA3-256 derived constants)
- MiMC-129/129 over GF(2^129) / (x^129 + x^5 + 1) (d = 3, 82 rounds, bijective cube map)
"""
from __future__ import annotations

import hashlib
from typing import List, Optional

# BN254 scalar field prime (alt_bn128 Fr)
BN254_P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
# Inverse of 7 modulo (BN254_P - 1) since gcd(7, p-1) = 1
_INV7_BN254 = pow(7, -1, BN254_P - 1)

# Deterministic MiMC-p/p round constants (c_0 = 0, c_i = SHA3-256(seed || i) mod p)
def _gen_bn254_constants(rounds: int = 91) -> List[int]:
    cs = [0]
    h = hashlib.sha3_256(b"mimc").digest()
    for _ in range(1, rounds):
        h = hashlib.sha3_256(h).digest()
        cs.append(int.from_bytes(h, "big") % BN254_P)
    return cs


MIMC_BN254_CONSTANTS = tuple(_gen_bn254_constants(91))


def _gf129_mul(a: int, b: int) -> int:
    # GF(2^129) modulo x^129 + x^5 + 1
    r = 0
    mask = (1 << 129) - 1
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a >> 129:
            a = (a & mask) ^ 0x21
        b >>= 1
    return r


def _gf129_pow(a: int, exp: int) -> int:
    r = 1
    while exp:
        if exp & 1:
            r = _gf129_mul(r, a)
        a = _gf129_mul(a, a)
        exp >>= 1
    return r


_INV3_GF129 = pow(3, -1, (1 << 129) - 1)


def _gen_gf129_constants(rounds: int = 82) -> List[int]:
    mask = (1 << 129) - 1
    cs = [0]
    h = hashlib.sha3_256(b"mimc129").digest()
    for _ in range(1, rounds):
        h = hashlib.sha3_256(h).digest()
        cs.append(int.from_bytes(h, "big") & mask)
    return cs


MIMC_GF129_CONSTANTS = tuple(_gen_gf129_constants(82))


class MimcCipher:
    """MiMC-p/p (BN254, 91r, x^7) and MiMC-129/129 (GF(2^129), 82r, x^3) bijective cipher."""

    def __init__(
        self,
        key: bytes = bytes(32),
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
        rounds: Optional[int] = None,
    ):
        self.variant = variant or "MiMC-p/p-BN254"
        self._is_bin = "129" in self.variant or "2N" in self.variant.upper()
        if self._is_bin:
            self.rounds = rounds or 82
            self.key_int = int.from_bytes(key or bytes(17), "big") & ((1 << 129) - 1)
            self._cs = MIMC_GF129_CONSTANTS[: self.rounds]
        else:
            self.rounds = rounds or 91
            self.key_int = int.from_bytes(key or bytes(32), "big") % BN254_P
            self._cs = MIMC_BN254_CONSTANTS[: self.rounds]

    def encrypt_int(self, x: int) -> int:
        if self._is_bin:
            st = x & ((1 << 129) - 1)
            for c in self._cs:
                t = st ^ self.key_int ^ c
                st = _gf129_mul(_gf129_mul(t, t), t)
            return st ^ self.key_int
        st = x % BN254_P
        for c in self._cs:
            st = pow((st + self.key_int + c) % BN254_P, 7, BN254_P)
        return (st + self.key_int) % BN254_P

    def decrypt_int(self, y: int) -> int:
        if self._is_bin:
            st = (y & ((1 << 129) - 1)) ^ self.key_int
            for c in reversed(self._cs):
                st = _gf129_pow(st, _INV3_GF129) ^ self.key_int ^ c
            return st
        st = (y - self.key_int) % BN254_P
        for c in reversed(self._cs):
            st = (pow(st, _INV7_BN254, BN254_P) - self.key_int - c) % BN254_P
        return st

    def encrypt_hex(self, pt_hex: str) -> str:
        nbytes = 17 if self._is_bin else 32
        x = int.from_bytes(bytes.fromhex(pt_hex), "big")
        return self.encrypt_int(x).to_bytes(nbytes, "big").hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        nbytes = 17 if self._is_bin else 32
        y = int.from_bytes(bytes.fromhex(ct_hex), "big")
        return self.decrypt_int(y).to_bytes(nbytes, "big").hex()
