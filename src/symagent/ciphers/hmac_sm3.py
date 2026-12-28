"""HMAC-SM3 (RFC 2104 / GB/T 32905-2016 / ISO/IEC 10118-3) Keyed-Hash MAC.

Pure-Python GB/T 32905-2016 SM3 hash + RFC 2104 HMAC construction (64-byte
block size, 32-byte digest), independent of OpenSSL build flags and bit-exact
against both GB/T 32905-2016 Appendix A test vectors and OpenSSL SM3.
"""

from __future__ import annotations

import struct

_SM3_IV = (
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
)


def _rotl32(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _p0(x: int) -> int:
    return x ^ _rotl32(x, 9) ^ _rotl32(x, 17)


def _p1(x: int) -> int:
    return x ^ _rotl32(x, 15) ^ _rotl32(x, 23)


def _ff(x: int, y: int, z: int, j: int) -> int:
    if j < 16:
        return x ^ y ^ z
    return (x & y) | (x & z) | (y & z)


def _gg(x: int, y: int, z: int, j: int) -> int:
    if j < 16:
        return x ^ y ^ z
    return (x & y) | ((~x & 0xFFFFFFFF) & z)


def sm3_digest(data: bytes) -> bytes:
    """Compute GB/T 32905-2016 SM3 256-bit digest."""
    msg = bytes(data)
    bit_len = len(msg) * 8
    padded = bytearray(msg)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded.extend(struct.pack(">Q", bit_len))

    v = list(_SM3_IV)
    for off in range(0, len(padded), 64):
        w = list(struct.unpack(">16I", padded[off : off + 64]))
        for j in range(16, 68):
            w.append(
                _p1(w[j - 16] ^ w[j - 9] ^ _rotl32(w[j - 3], 15))
                ^ _rotl32(w[j - 13], 7)
                ^ w[j - 6]
            )
        w1 = [w[j] ^ w[j + 4] for j in range(64)]

        a, b, c, d, e, f, g, h = v
        for j in range(64):
            t_j = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rotl32((_rotl32(a, 12) + e + _rotl32(t_j, j % 32)) & 0xFFFFFFFF, 7)
            ss2 = ss1 ^ _rotl32(a, 12)
            tt1 = (_ff(a, b, c, j) + d + ss2 + w1[j]) & 0xFFFFFFFF
            tt2 = (_gg(e, f, g, j) + h + ss1 + w[j]) & 0xFFFFFFFF
            d = c
            c = _rotl32(b, 9)
            b = a
            a = tt1
            h = g
            g = _rotl32(f, 19)
            f = e
            e = _p0(tt2)

        v = [
            v[0] ^ a, v[1] ^ b, v[2] ^ c, v[3] ^ d,
            v[4] ^ e, v[5] ^ f, v[6] ^ g, v[7] ^ h,
        ]
    return struct.pack(">8I", *v)


def hmac_sm3(key: bytes, message: bytes) -> bytes:
    """Compute RFC 2104 HMAC-SM3 (64-byte block size, 32-byte MAC)."""
    block_size = 64
    k = bytes(key)
    if len(k) > block_size:
        k = sm3_digest(k)
    k = k.ljust(block_size, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return sm3_digest(opad + sm3_digest(ipad + bytes(message)))


class HmacSm3Cipher:
    name = "HMAC-SM3"

    def __init__(self, key: bytes, *, variant: str = "HMAC-SM3"):
        self.key = bytes(key)
        self.variant = variant

    def digest(self, data: bytes) -> bytes:
        return hmac_sm3(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return hmac_sm3(self.key, bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
