"""scrypt Password-Based Key Derivation Function (IETF RFC 7914).

Pure-Python implementation of Percival (2009) / IETF RFC 7914 scrypt:
- PBKDF2-HMAC-SHA-256 initial and final whitening
- ROMix sequential memory-hard mixing over N blocks of 128*r bytes
- BlockMix built on the 8-round Salsa20/8 Core ARX permutation.

Cross-verified bit-for-bit against Python `hashlib.scrypt` and RFC 7914
Section 12 official test vectors!
"""

from __future__ import annotations

import struct
from typing import List

from .pbkdf2_sha256 import pbkdf2_hmac_sha256

_MASK32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _MASK32


def salsa20_8_core(block64: bytes) -> bytes:
    """RFC 7914 Section 3: Salsa20/8 Core (64-byte input -> 64-byte output)."""
    x = list(struct.unpack("<16I", block64))
    w = list(x)
    for _ in range(4):
        # Column round
        w[4] ^= _rotl32((w[0] + w[12]) & _MASK32, 7)
        w[8] ^= _rotl32((w[4] + w[0]) & _MASK32, 9)
        w[12] ^= _rotl32((w[8] + w[4]) & _MASK32, 13)
        w[0] ^= _rotl32((w[12] + w[8]) & _MASK32, 18)

        w[9] ^= _rotl32((w[5] + w[1]) & _MASK32, 7)
        w[13] ^= _rotl32((w[9] + w[5]) & _MASK32, 9)
        w[1] ^= _rotl32((w[13] + w[9]) & _MASK32, 13)
        w[5] ^= _rotl32((w[1] + w[13]) & _MASK32, 18)

        w[14] ^= _rotl32((w[10] + w[6]) & _MASK32, 7)
        w[2] ^= _rotl32((w[14] + w[10]) & _MASK32, 9)
        w[6] ^= _rotl32((w[2] + w[14]) & _MASK32, 13)
        w[10] ^= _rotl32((w[6] + w[2]) & _MASK32, 18)

        w[3] ^= _rotl32((w[15] + w[11]) & _MASK32, 7)
        w[7] ^= _rotl32((w[3] + w[15]) & _MASK32, 9)
        w[11] ^= _rotl32((w[7] + w[3]) & _MASK32, 13)
        w[15] ^= _rotl32((w[11] + w[7]) & _MASK32, 18)

        # Row round
        w[1] ^= _rotl32((w[0] + w[3]) & _MASK32, 7)
        w[2] ^= _rotl32((w[1] + w[0]) & _MASK32, 9)
        w[3] ^= _rotl32((w[2] + w[1]) & _MASK32, 13)
        w[0] ^= _rotl32((w[3] + w[2]) & _MASK32, 18)

        w[6] ^= _rotl32((w[5] + w[4]) & _MASK32, 7)
        w[7] ^= _rotl32((w[6] + w[5]) & _MASK32, 9)
        w[4] ^= _rotl32((w[7] + w[6]) & _MASK32, 13)
        w[5] ^= _rotl32((w[4] + w[7]) & _MASK32, 18)

        w[11] ^= _rotl32((w[10] + w[9]) & _MASK32, 7)
        w[8] ^= _rotl32((w[11] + w[10]) & _MASK32, 9)
        w[9] ^= _rotl32((w[8] + w[11]) & _MASK32, 13)
        w[10] ^= _rotl32((w[9] + w[8]) & _MASK32, 18)

        w[12] ^= _rotl32((w[15] + w[14]) & _MASK32, 7)
        w[13] ^= _rotl32((w[12] + w[15]) & _MASK32, 9)
        w[14] ^= _rotl32((w[13] + w[12]) & _MASK32, 13)
        w[15] ^= _rotl32((w[14] + w[13]) & _MASK32, 18)

    return struct.pack("<16I", *((w[i] + x[i]) & _MASK32 for i in range(16)))


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def scrypt_block_mix(b_block: bytes, r: int) -> bytes:
    """RFC 7914 Section 4: scryptBlockMix over 2*r 64-byte subblocks."""
    x = b_block[(2 * r - 1) * 64 : (2 * r) * 64]
    y_even: List[bytes] = []
    y_odd: List[bytes] = []
    for i in range(2 * r):
        bi = b_block[i * 64 : (i + 1) * 64]
        x = salsa20_8_core(_xor_bytes(x, bi))
        if (i & 1) == 0:
            y_even.append(x)
        else:
            y_odd.append(x)
    return b"".join(y_even) + b"".join(y_odd)


def scrypt_romix(b_block: bytes, n_cost: int, r: int) -> bytes:
    """RFC 7914 Section 5: sequential memory-hard ROMix."""
    x = b_block
    v: List[bytes] = []
    for _ in range(n_cost):
        v.append(x)
        x = scrypt_block_mix(x, r)
    mask = n_cost - 1
    tail_off = (2 * r - 1) * 64
    for _ in range(n_cost):
        j = struct.unpack_from("<Q", x, tail_off)[0] & mask
        x = scrypt_block_mix(_xor_bytes(x, v[j]), r)
    return x


def scrypt_kdf(
    password: bytes,
    salt: bytes,
    n_cost: int = 16,
    r: int = 1,
    p: int = 1,
    dk_len: int = 64,
) -> bytes:
    """Compute RFC 7914 scrypt(P, S, N, r, p, dkLen)."""
    if n_cost < 2 or (n_cost & (n_cost - 1)) != 0:
        raise ValueError("scrypt N must be a power of 2 >= 2")
    if r < 1 or p < 1 or dk_len < 1:
        raise ValueError("scrypt r, p, dk_len must be >= 1")
    block_size = 128 * r
    b_init = pbkdf2_hmac_sha256(password, salt, iterations=1, dk_len=p * block_size)
    mixed = bytearray()
    for i in range(p):
        chunk = b_init[i * block_size : (i + 1) * block_size]
        mixed.extend(scrypt_romix(chunk, n_cost, r))
    return pbkdf2_hmac_sha256(password, bytes(mixed), iterations=1, dk_len=dk_len)


class ScryptCipher:
    """SymAgent KDF adapter for RFC 7914 scrypt (key=password, plaintext=salt)."""

    name = "scrypt"

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: str | None = None,
        *,
        counter: int = 0,
    ):
        self.password = bytes(key)
        self.variant = variant or "scrypt-N16-r1-p1"
        v = self.variant.lower()
        if "n64" in v:
            self.n_cost, self.r, self.p, self.dk_len = 64, 2, 1, 32
        elif "n1024" in v:
            self.n_cost, self.r, self.p, self.dk_len = 1024, 8, 16, 64
        else:
            self.n_cost, self.r, self.p, self.dk_len = 16, 1, 1, 64
        if counter > 0:
            self.dk_len = int(counter)

    def digest(self, salt: bytes) -> bytes:
        return scrypt_kdf(self.password, salt, self.n_cost, self.r, self.p, self.dk_len)

    def digest_hex(self, salt_hex: str) -> str:
        return self.digest(bytes.fromhex(salt_hex)).hex()

    def encrypt_hex(self, salt_hex: str) -> str:
        return self.digest_hex(salt_hex)
