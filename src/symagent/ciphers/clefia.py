"""Reference implementation of CLEFIA.

CLEFIA is a 128-bit block cipher with 128/192/256-bit keys and a
4-branch generalized Feistel structure.  The implementation follows the
ISO/IEC 29192-2 specification and the RFC 6114 test vectors.
"""

from __future__ import annotations

from .base import BlockCipher

S0 = [
    0x57, 0x49, 0xD1, 0xC6, 0x2F, 0x33, 0x74, 0xFB, 0x95, 0x6D, 0x82, 0xEA, 0x0E, 0xB0, 0xA8, 0x1C,
    0x28, 0xD0, 0x4B, 0x92, 0x5C, 0xEE, 0x85, 0xB1, 0xC4, 0x0A, 0x76, 0x3D, 0x63, 0xF9, 0x17, 0xAF,
    0xBF, 0xA1, 0x19, 0x65, 0xF7, 0x7A, 0x32, 0x20, 0x06, 0xCE, 0xE4, 0x83, 0x9D, 0x5B, 0x4C, 0xD8,
    0x42, 0x5D, 0x2E, 0xE8, 0xD4, 0x9B, 0x0F, 0x13, 0x3C, 0x89, 0x67, 0xC0, 0x71, 0xAA, 0xB6, 0xF5,
    0xA4, 0xBE, 0xFD, 0x8C, 0x12, 0x00, 0x97, 0xDA, 0x78, 0xE1, 0xCF, 0x6B, 0x39, 0x43, 0x55, 0x26,
    0x30, 0x98, 0xCC, 0xDD, 0xEB, 0x54, 0xB3, 0x8F, 0x4E, 0x16, 0xFA, 0x22, 0xA5, 0x77, 0x09, 0x61,
    0xD6, 0x2A, 0x53, 0x37, 0x45, 0xC1, 0x6C, 0xAE, 0xEF, 0x70, 0x08, 0x99, 0x8B, 0x1D, 0xF2, 0xB4,
    0xE9, 0xC7, 0x9F, 0x4A, 0x31, 0x25, 0xFE, 0x7C, 0xD3, 0xA2, 0xBD, 0x56, 0x14, 0x88, 0x60, 0x0B,
    0xCD, 0xE2, 0x34, 0x50, 0x9E, 0xDC, 0x11, 0x05, 0x2B, 0xB7, 0xA9, 0x48, 0xFF, 0x66, 0x8A, 0x73,
    0x03, 0x75, 0x86, 0xF1, 0x6A, 0xA7, 0x40, 0xC2, 0xB9, 0x2C, 0xDB, 0x1F, 0x58, 0x94, 0x3E, 0xED,
    0xFC, 0x1B, 0xA0, 0x04, 0xB8, 0x8D, 0xE6, 0x59, 0x62, 0x93, 0x35, 0x7E, 0xCA, 0x21, 0xDF, 0x47,
    0x15, 0xF3, 0xBA, 0x7F, 0xA6, 0x69, 0xC8, 0x4D, 0x87, 0x3B, 0x9C, 0x01, 0xE0, 0xDE, 0x24, 0x52,
    0x7B, 0x0C, 0x68, 0x1E, 0x80, 0xB2, 0x5A, 0xE7, 0xAD, 0xD5, 0x23, 0xF4, 0x46, 0x3F, 0x91, 0xC9,
    0x6E, 0x84, 0x72, 0xBB, 0x0D, 0x18, 0xD9, 0x96, 0xF0, 0x5F, 0x41, 0xAC, 0x27, 0xC5, 0xE3, 0x3A,
    0x81, 0x6F, 0x07, 0xA3, 0x79, 0xF6, 0x2D, 0x38, 0x1A, 0x44, 0x5E, 0xB5, 0xD2, 0xEC, 0xCB, 0x90,
    0x9A, 0x36, 0xE5, 0x29, 0xC3, 0x4F, 0xAB, 0x64, 0x51, 0xF8, 0x10, 0xD7, 0xBC, 0x02, 0x7D, 0x8E,
]
S1 = [
    0x6C, 0xDA, 0xC3, 0xE9, 0x4E, 0x9D, 0x0A, 0x3D, 0xB8, 0x36, 0xB4, 0x38, 0x13, 0x34, 0x0C, 0xD9,
    0xBF, 0x74, 0x94, 0x8F, 0xB7, 0x9C, 0xE5, 0xDC, 0x9E, 0x07, 0x49, 0x4F, 0x98, 0x2C, 0xB0, 0x93,
    0x12, 0xEB, 0xCD, 0xB3, 0x92, 0xE7, 0x41, 0x60, 0xE3, 0x21, 0x27, 0x3B, 0xE6, 0x19, 0xD2, 0x0E,
    0x91, 0x11, 0xC7, 0x3F, 0x2A, 0x8E, 0xA1, 0xBC, 0x2B, 0xC8, 0xC5, 0x0F, 0x5B, 0xF3, 0x87, 0x8B,
    0xFB, 0xF5, 0xDE, 0x20, 0xC6, 0xA7, 0x84, 0xCE, 0xD8, 0x65, 0x51, 0xC9, 0xA4, 0xEF, 0x43, 0x53,
    0x25, 0x5D, 0x9B, 0x31, 0xE8, 0x3E, 0x0D, 0xD7, 0x80, 0xFF, 0x69, 0x8A, 0xBA, 0x0B, 0x73, 0x5C,
    0x6E, 0x54, 0x15, 0x62, 0xF6, 0x35, 0x30, 0x52, 0xA3, 0x16, 0xD3, 0x28, 0x32, 0xFA, 0xAA, 0x5E,
    0xCF, 0xEA, 0xED, 0x78, 0x33, 0x58, 0x09, 0x7B, 0x63, 0xC0, 0xC1, 0x46, 0x1E, 0xDF, 0xA9, 0x99,
    0x55, 0x04, 0xC4, 0x86, 0x39, 0x77, 0x82, 0xEC, 0x40, 0x18, 0x90, 0x97, 0x59, 0xDD, 0x83, 0x1F,
    0x9A, 0x37, 0x06, 0x24, 0x64, 0x7C, 0xA5, 0x56, 0x48, 0x08, 0x85, 0xD0, 0x61, 0x26, 0xCA, 0x6F,
    0x7E, 0x6A, 0xB6, 0x71, 0xA0, 0x70, 0x05, 0xD1, 0x45, 0x8C, 0x23, 0x1C, 0xF0, 0xEE, 0x89, 0xAD,
    0x7A, 0x4B, 0xC2, 0x2F, 0xDB, 0x5A, 0x4D, 0x76, 0x67, 0x17, 0x2D, 0xF4, 0xCB, 0xB1, 0x4A, 0xA8,
    0xB5, 0x22, 0x47, 0x3A, 0xD5, 0x10, 0x4C, 0x72, 0xCC, 0x00, 0xF9, 0xE0, 0xFD, 0xE2, 0xFE, 0xAE,
    0xF8, 0x5F, 0xAB, 0xF1, 0x1B, 0x42, 0x81, 0xD6, 0xBE, 0x44, 0x29, 0xA6, 0x57, 0xB9, 0xAF, 0xF2,
    0xD4, 0x75, 0x66, 0xBB, 0x68, 0x9F, 0x50, 0x02, 0x01, 0x3C, 0x7F, 0x8D, 0x1A, 0x88, 0xBD, 0xAC,
    0xF7, 0xE4, 0x79, 0x96, 0xA2, 0xFC, 0x6D, 0xB2, 0x6B, 0x03, 0xE1, 0x2E, 0x7D, 0x14, 0x95, 0x1D,
]


def _mul2(value: int) -> int:
    if value & 0x80:
        value ^= 0x0E
    return ((value << 1) | (value >> 7)) & 0xFF


def _mul4(value: int) -> int:
    return _mul2(_mul2(value))


def _mul6(value: int) -> int:
    return _mul2(value) ^ _mul4(value)


def _mul8(value: int) -> int:
    return _mul2(_mul4(value))


def _mul_a(value: int) -> int:
    return _mul2(value) ^ _mul8(value)


def _f0(src: bytes, offset: int, rk: bytes) -> bytes:
    x = [src[offset + i] ^ rk[i] for i in range(4)]
    z = [S0[x[0]], S1[x[1]], S0[x[2]], S1[x[3]]]
    y = [
        z[0] ^ _mul2(z[1]) ^ _mul4(z[2]) ^ _mul6(z[3]),
        _mul2(z[0]) ^ z[1] ^ _mul6(z[2]) ^ _mul4(z[3]),
        _mul4(z[0]) ^ _mul6(z[1]) ^ z[2] ^ _mul2(z[3]),
        _mul6(z[0]) ^ _mul4(z[1]) ^ _mul2(z[2]) ^ z[3],
    ]
    return bytes(y)


def _f1(src: bytes, offset: int, rk: bytes) -> bytes:
    x = [src[offset + i] ^ rk[i] for i in range(4)]
    z = [S1[x[0]], S0[x[1]], S1[x[2]], S0[x[3]]]
    y = [
        z[0] ^ _mul8(z[1]) ^ _mul2(z[2]) ^ _mul_a(z[3]),
        _mul8(z[0]) ^ z[1] ^ _mul_a(z[2]) ^ _mul2(z[3]),
        _mul2(z[0]) ^ _mul_a(z[1]) ^ z[2] ^ _mul8(z[3]),
        _mul_a(z[0]) ^ _mul2(z[1]) ^ _mul8(z[2]) ^ z[3],
    ]
    return bytes(y)


def _gfn4(x: bytes, rk: bytes, rounds: int) -> bytes:
    fin = bytes(x)
    rk_offset = 0
    for round_no in range(rounds):
        fout = bytearray(16)
        fout[0:4] = fin[0:4]
        fout[4:8] = bytes(a ^ b for a, b in zip(fin[4:8], _f0(fin, 0, rk[rk_offset:rk_offset + 4])))
        fout[8:12] = fin[8:12]
        fout[12:16] = bytes(a ^ b for a, b in zip(fin[12:16], _f1(fin, 8, rk[rk_offset + 4:rk_offset + 8])))
        rk_offset += 8
        if round_no != rounds - 1:
            fin = bytes(fout[4:16]) + bytes(fout[0:4])
        else:
            fin = bytes(fout)
    return fin


def _gfn4_inv(x: bytes, rk: bytes, rounds: int) -> bytes:
    fin = bytes(x)
    for round_no in range(rounds - 1, -1, -1):
        offset = round_no * 8
        fout = bytearray(16)
        fout[0:4] = fin[0:4]
        fout[4:8] = bytes(a ^ b for a, b in zip(fin[4:8], _f0(fin, 0, rk[offset:offset + 4])))
        fout[8:12] = fin[8:12]
        fout[12:16] = bytes(a ^ b for a, b in zip(fin[12:16], _f1(fin, 8, rk[offset + 4:offset + 8])))
        if round_no != 0:
            fin = bytes(fout[12:16]) + bytes(fout[0:12])
        else:
            fin = bytes(fout)
    return fin


def _gfn8(x: bytes, rk: bytes, rounds: int) -> bytes:
    fin = bytes(x)
    rk_offset = 0
    for round_no in range(rounds):
        fout = bytearray(32)
        fout[0:4] = fin[0:4]
        fout[4:8] = bytes(a ^ b for a, b in zip(fin[4:8], _f0(fin, 0, rk[rk_offset:rk_offset + 4])))
        fout[8:12] = fin[8:12]
        fout[12:16] = bytes(a ^ b for a, b in zip(fin[12:16], _f1(fin, 8, rk[rk_offset + 4:rk_offset + 8])))
        fout[16:20] = fin[16:20]
        fout[20:24] = bytes(a ^ b for a, b in zip(fin[20:24], _f0(fin, 16, rk[rk_offset + 8:rk_offset + 12])))
        fout[24:28] = fin[24:28]
        fout[28:32] = bytes(a ^ b for a, b in zip(fin[28:32], _f1(fin, 24, rk[rk_offset + 12:rk_offset + 16])))
        rk_offset += 16
        if round_no != rounds - 1:
            fin = bytes(fout[4:32]) + bytes(fout[0:4])
        else:
            fin = bytes(fout)
    return fin


def _double_swap(lk: bytearray) -> None:
    t = bytearray(16)
    t[0] = ((lk[0] << 7) | (lk[1] >> 1)) & 0xFF
    t[1] = ((lk[1] << 7) | (lk[2] >> 1)) & 0xFF
    t[2] = ((lk[2] << 7) | (lk[3] >> 1)) & 0xFF
    t[3] = ((lk[3] << 7) | (lk[4] >> 1)) & 0xFF
    t[4] = ((lk[4] << 7) | (lk[5] >> 1)) & 0xFF
    t[5] = ((lk[5] << 7) | (lk[6] >> 1)) & 0xFF
    t[6] = ((lk[6] << 7) | (lk[7] >> 1)) & 0xFF
    t[7] = ((lk[7] << 7) | (lk[15] & 0x7F)) & 0xFF
    t[8] = ((lk[8] >> 7) | (lk[0] & 0xFE)) & 0xFF
    t[9] = ((lk[9] >> 7) | ((lk[8] << 1) & 0xFF)) & 0xFF
    t[10] = ((lk[10] >> 7) | ((lk[9] << 1) & 0xFF)) & 0xFF
    t[11] = ((lk[11] >> 7) | ((lk[10] << 1) & 0xFF)) & 0xFF
    t[12] = ((lk[12] >> 7) | ((lk[11] << 1) & 0xFF)) & 0xFF
    t[13] = ((lk[13] >> 7) | ((lk[12] << 1) & 0xFF)) & 0xFF
    t[14] = ((lk[14] >> 7) | ((lk[13] << 1) & 0xFF)) & 0xFF
    t[15] = ((lk[15] >> 7) | ((lk[14] << 1) & 0xFF)) & 0xFF
    lk[:] = t


def _con_set(iv: bytes, count: int) -> bytearray:
    con = bytearray(count * 8)
    t = [iv[0], iv[1]]
    pos = 0
    for _ in range(count):
        con[pos] = t[0] ^ 0xB7
        con[pos + 1] = t[1] ^ 0xE1
        con[pos + 2] = (~((t[0] << 1) | (t[1] >> 7))) & 0xFF
        con[pos + 3] = (~((t[1] << 1) | (t[0] >> 7))) & 0xFF
        con[pos + 4] = (~t[0] ^ 0x24) & 0xFF
        con[pos + 5] = (~t[1] ^ 0x3F) & 0xFF
        con[pos + 6] = t[1]
        con[pos + 7] = t[0]
        pos += 8
        if t[1] & 1:
            t[0] ^= 0xA8
            t[1] ^= 0x30
        tmp = t[0] << 7
        t[0] = ((t[0] >> 1) | (t[1] << 7)) & 0xFF
        t[1] = ((t[1] >> 1) | tmp) & 0xFF
    return con


def _key_set_128(key: bytes) -> tuple[int, bytearray]:
    rounds = 18
    con = _con_set(bytes([0x42, 0x8A]), 30)
    lk = bytearray(_gfn4(key, con, 12))
    rk = bytearray(8 * (2 * rounds + 1))
    rk[0:8] = key[0:8]
    for i in range(9):
        rk[8 + i * 16:8 + i * 16 + 16] = bytes(
            a ^ b for a, b in zip(lk, con[i * 16 + 96:i * 16 + 112])
        )
        if i % 2 != 0:
            rk[8 + i * 16:8 + i * 16 + 16] = bytes(
                a ^ b for a, b in zip(rk[8 + i * 16:8 + i * 16 + 16], key)
            )
        _double_swap(lk)
    rk[8 + 144:8 + 152] = key[8:16]
    return rounds, rk


def _key_set_192(key: bytes) -> tuple[int, bytearray]:
    rounds = 22
    key256 = bytearray(key + bytes((~x) & 0xFF for x in key[:8]))
    con = _con_set(bytes([0x71, 0x37]), 42)
    lk = bytearray(_gfn8(key256, con, 10))
    rk = bytearray(8 * (2 * rounds + 1))
    rk[0:8] = bytes(a ^ b for a, b in zip(key256, key256[16:32]))
    ll = lk[:16]
    lr = lk[16:32]
    for i in range(11):
        if ((i // 2) % 2) != 0:
            block = bytes(a ^ b for a, b in zip(lr, con[i * 16 + 160:i * 16 + 176]))
            if i % 2 != 0:
                block = bytes(a ^ b for a, b in zip(block, key256[0:16]))
            _double_swap(lr)
        else:
            block = bytes(a ^ b for a, b in zip(ll, con[i * 16 + 160:i * 16 + 176]))
            if i % 2 != 0:
                block = bytes(a ^ b for a, b in zip(block, key256[16:32]))
            _double_swap(ll)
        rk[8 + i * 16:8 + i * 16 + 16] = block
    rk[8 + 176:8 + 184] = bytes(a ^ b for a, b in zip(key256[8:16], key256[24:32]))
    return rounds, rk


def _key_set_256(key: bytes) -> tuple[int, bytearray]:
    rounds = 26
    con = _con_set(bytes([0xB5, 0xC0]), 46)
    lk = bytearray(_gfn8(key, con, 10))
    rk = bytearray(8 * (2 * rounds + 1))
    rk[0:8] = bytes(a ^ b for a, b in zip(key, key[16:32]))
    ll = lk[:16]
    lr = lk[16:32]
    for i in range(13):
        if ((i // 2) % 2) != 0:
            block = bytes(a ^ b for a, b in zip(lr, con[i * 16 + 160:i * 16 + 176]))
            if i % 2 != 0:
                block = bytes(a ^ b for a, b in zip(block, key[0:16]))
            _double_swap(lr)
        else:
            block = bytes(a ^ b for a, b in zip(ll, con[i * 16 + 160:i * 16 + 176]))
            if i % 2 != 0:
                block = bytes(a ^ b for a, b in zip(block, key[16:32]))
            _double_swap(ll)
        rk[8 + i * 16:8 + i * 16 + 16] = block
    rk[8 + 208:8 + 216] = bytes(a ^ b for a, b in zip(key[8:16], key[24:32]))
    return rounds, rk


class ClefiaCipher(BlockCipher):
    block_bytes = 16

    def __init__(self, key: bytes):
        if len(key) == 16:
            self.rounds, self.rk = _key_set_128(key)
        elif len(key) == 24:
            self.rounds, self.rk = _key_set_192(key)
        elif len(key) == 32:
            self.rounds, self.rk = _key_set_256(key)
        else:
            raise ValueError("CLEFIA key must be 16, 24 or 32 bytes")
        self.key_bytes = len(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("CLEFIA block must be 16 bytes")
        state = bytearray(block)
        state[4:8] = bytes(a ^ b for a, b in zip(state[4:8], self.rk[0:4]))
        state[12:16] = bytes(a ^ b for a, b in zip(state[12:16], self.rk[4:8]))
        out = _gfn4(bytes(state), bytes(self.rk[8:]), self.rounds)
        out = bytearray(out)
        offset = 8 + self.rounds * 8
        out[4:8] = bytes(a ^ b for a, b in zip(out[4:8], self.rk[offset:offset + 4]))
        out[12:16] = bytes(a ^ b for a, b in zip(out[12:16], self.rk[offset + 4:offset + 8]))
        return bytes(out)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("CLEFIA block must be 16 bytes")
        state = bytearray(block)
        offset = self.rounds * 8 + 8
        state[4:8] = bytes(a ^ b for a, b in zip(state[4:8], self.rk[offset:offset + 4]))
        state[12:16] = bytes(a ^ b for a, b in zip(state[12:16], self.rk[offset + 4:offset + 8]))
        out = _gfn4_inv(bytes(state), bytes(self.rk[8:]), self.rounds)
        out = bytearray(out)
        out[4:8] = bytes(a ^ b for a, b in zip(out[4:8], self.rk[0:4]))
        out[12:16] = bytes(a ^ b for a, b in zip(out[12:16], self.rk[4:8]))
        return bytes(out)
