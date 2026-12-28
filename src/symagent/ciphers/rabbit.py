"""Rabbit stream cipher reference implementation (IETF RFC 4503 / eSTREAM Software Portfolio Winner).

Designed by Martin Boesgaard, Mette Vesterager, Thomas Pedersen, Jesper Christiansen
& Ove Scavenius (FSE 2003 / RFC 4503 / eSTREAM Final Portfolio):
- 128-bit key, optional 64-bit IV, 513-bit internal state (8x32-bit state X,
  8x32-bit counter C, 1-bit carry phi)
- Exact RFC 4503 Appendix A.1 (no IV) & Appendix A.2 (with IV) KAT compliance.
"""
from __future__ import annotations

from typing import List, Optional

MASK32 = 0xFFFFFFFF
_A = (
    0x4D34D34D, 0xD34D34D3, 0x34D34D34, 0x4D34D34D,
    0xD34D34D3, 0x34D34D34, 0x4D34D34D, 0xD34D34D3,
)


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def _g_func(u: int) -> int:
    u &= MASK32
    sq = u * u
    return ((sq & MASK32) ^ ((sq >> 32) & MASK32)) & MASK32


class RabbitCipher:
    """Rabbit eSTREAM Software Portfolio Winner & RFC 4503 stream cipher."""

    key_bytes = 16
    iv_bytes = 8

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Rabbit requires a 16-byte (128-bit) key")
        self.key = key
        self.nonce = nonce  # empty -> RFC 4503 Appendix A.1 (no IV setup); 8 bytes -> A.2 (IV setup)
        self.variant = variant or ("Rabbit-IV" if len(nonce) == 8 else "Rabbit")
        self._x = [0] * 8
        self._c = [0] * 8
        self._carry = 0
        self._key_setup(key)
        if len(nonce) == 8:
            self._iv_setup(nonce)
        elif len(nonce) not in (0, 8):
            self._iv_setup((nonce + bytes(8))[:8])

    def _next_state(self) -> None:
        # Counter system update
        for j in range(8):
            tmp = self._c[j] + _A[j] + self._carry
            self._carry = 1 if tmp >= (1 << 32) else 0
            self._c[j] = tmp & MASK32
        # Nonlinear g-function
        g = [_g_func((self._x[j] + self._c[j]) & MASK32) for j in range(8)]
        # Next state X
        nx = [0] * 8
        nx[0] = (g[0] + _rotl32(g[7], 16) + _rotl32(g[6], 16)) & MASK32
        nx[1] = (g[1] + _rotl32(g[0], 8) + g[7]) & MASK32
        nx[2] = (g[2] + _rotl32(g[1], 16) + _rotl32(g[0], 16)) & MASK32
        nx[3] = (g[3] + _rotl32(g[2], 8) + g[1]) & MASK32
        nx[4] = (g[4] + _rotl32(g[3], 16) + _rotl32(g[2], 16)) & MASK32
        nx[5] = (g[5] + _rotl32(g[4], 8) + g[3]) & MASK32
        nx[6] = (g[6] + _rotl32(g[5], 16) + _rotl32(g[4], 16)) & MASK32
        nx[7] = (g[7] + _rotl32(g[6], 8) + g[5]) & MASK32
        self._x = nx

    def _key_setup(self, key: bytes) -> None:
        # RFC 4503 §2.3: key is big-endian octet sequence K[15..0] where K[0] is least significant byte!
        # Specifically: subkeys K_j = 16-bit word from key[14 - 2*j : 16 - 2*j] (big-endian bytes -> LE subkey index)
        # Wait: RFC 4503 Appendix A specifies key[0] is MSB (K[127..120]) and key[15] is LSB (K[7..0]):
        # k_j = K[16*j+15 .. 16*j] => k_0 = key[14:16] big-endian, k_7 = key[0:2] big-endian!
        k = [int.from_bytes(key[14 - 2 * j : 16 - 2 * j], "big") for j in range(8)]
        for j in range(8):
            if j % 2 == 0:
                self._x[j] = ((k[(j + 1) % 8] << 16) | k[j]) & MASK32
                self._c[j] = ((k[(j + 4) % 8] << 16) | k[(j + 5) % 8]) & MASK32
            else:
                self._x[j] = ((k[(j + 5) % 8] << 16) | k[(j + 4) % 8]) & MASK32
                self._c[j] = ((k[j] << 16) | k[(j + 1) % 8]) & MASK32
        self._carry = 0
        for _ in range(4):
            self._next_state()
        for j in range(8):
            self._c[j] ^= self._x[(j + 4) % 8]

    def _iv_setup(self, iv: bytes) -> None:
        # RFC 4503 §2.4: iv[0..7] is big-endian IV[63..0] (iv[7] is LSB IV[7..0])
        iv_int = int.from_bytes(iv, "big")
        iv_lo = iv_int & MASK32
        iv_hi = (iv_int >> 32) & MASK32
        iv_m1 = ((iv_hi & 0xFFFF0000) | ((iv_lo >> 16) & 0xFFFF)) & MASK32
        iv_m2 = (((iv_hi & 0xFFFF) << 16) | (iv_lo & 0xFFFF)) & MASK32
        self._c[0] ^= iv_lo
        self._c[1] ^= iv_m1
        self._c[2] ^= iv_hi
        self._c[3] ^= iv_m2
        self._c[4] ^= iv_lo
        self._c[5] ^= iv_m1
        self._c[6] ^= iv_hi
        self._c[7] ^= iv_m2
        for _ in range(4):
            self._next_state()

    def _extract_block(self) -> bytes:
        self._next_state()
        x = self._x
        s0 = (x[0] & 0xFFFF) ^ ((x[5] >> 16) & 0xFFFF)
        s1 = ((x[0] >> 16) & 0xFFFF) ^ (x[3] & 0xFFFF)
        s2 = (x[2] & 0xFFFF) ^ ((x[7] >> 16) & 0xFFFF)
        s3 = ((x[2] >> 16) & 0xFFFF) ^ (x[5] & 0xFFFF)
        s4 = (x[4] & 0xFFFF) ^ ((x[1] >> 16) & 0xFFFF)
        s5 = ((x[4] >> 16) & 0xFFFF) ^ (x[7] & 0xFFFF)
        s6 = (x[6] & 0xFFFF) ^ ((x[3] >> 16) & 0xFFFF)
        s7 = ((x[6] >> 16) & 0xFFFF) ^ (x[1] & 0xFFFF)
        # RFC 4503 Appendix A outputs S[127..0] in big-endian byte order: s7 || s6 || ... || s0
        return b"".join(w.to_bytes(2, "big") for w in (s7, s6, s5, s4, s3, s2, s1, s0))

    def keystream(self, nbytes: int) -> bytes:
        c = RabbitCipher(self.key, self.nonce, variant=self.variant)
        out = bytearray()
        while len(out) < nbytes:
            out.extend(c._extract_block())
        return bytes(out[:nbytes])

    def encrypt(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    decrypt = encrypt

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt(bytes.fromhex(pt_hex)).hex()

    decrypt_hex = encrypt_hex
