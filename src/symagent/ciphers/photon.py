"""Reference implementation of PHOTON-128/16/16.

PHOTON is a family of lightweight sponge hash functions.  This module
implements the 128-bit digest variant with a 144-bit internal state,
following the published PHOTON reference implementation.
"""

from __future__ import annotations

SBOX = [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2]
A144 = [
    0x1, 0x2, 0x8, 0x5, 0x8, 0x2,
    0x2, 0x5, 0x1, 0x2, 0x6, 0xC,
    0xC, 0x9, 0xF, 0x8, 0x8, 0xD,
    0xD, 0x5, 0xB, 0x3, 0xA, 0x1,
    0x1, 0xF, 0xD, 0xE, 0xB, 0x8,
    0x8, 0x2, 0x3, 0x3, 0x2, 0x8,
]
IC = [0, 1, 3, 7, 6, 4]
RC = [1, 3, 7, 14, 13, 11, 6, 12, 9, 2, 5, 10]
D = 6
STATE_BYTES = 18
RATE = 2


def _mul(a: int, b: int) -> int:
    out = 0
    for _ in range(4):
        if b & 1:
            out ^= a
        high = a & 0x8
        a = (a << 1) & 0xF
        if high:
            a ^= 0x3
        b >>= 1
    return out


def _permutation(cells: bytearray) -> None:
    for round_no in range(12):
        for i in range(D):
            cells[i * 3] ^= (RC[round_no] ^ IC[i]) << 4
        for i in range(STATE_BYTES):
            value = cells[i]
            cells[i] = SBOX[value & 0xF] | (SBOX[value >> 4] << 4)
        for i in range(1, D):
            packed = (cells[i * 3] << 16) | (cells[i * 3 + 1] << 8) | cells[i * 3 + 2]
            packed = ((packed << (4 * i)) | (packed >> (4 * (D - i)))) & 0xFFFFFF
            cells[i * 3] = (packed >> 16) & 0xFF
            cells[i * 3 + 1] = (packed >> 8) & 0xFF
            cells[i * 3 + 2] = packed & 0xFF
        for col in range(D):
            vector = []
            for row in range(D):
                value = cells[(col + D * row) // 2]
                vector.append((value >> 4) if col % 2 == 0 else (value & 0xF))
            mixed = [0] * D
            for row in range(D):
                acc = 0
                for index in range(D):
                    acc ^= _mul(A144[D * row + index], vector[index])
                mixed[row] = acc
            for row in range(D):
                pos = (col + D * row) // 2
                if col % 2 == 0:
                    cells[pos] = (cells[pos] & 0x0F) | (mixed[row] << 4)
                else:
                    cells[pos] = (cells[pos] & 0xF0) | mixed[row]


class PhotonCipher:
    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: str = "PHOTON-128/16/16", counter: int = 0):
        if key:
            raise ValueError("PHOTON is a hash function and does not take a key")

    def digest(self, data: bytes) -> bytes:
        cells = bytearray(STATE_BYTES)
        cells[15] = 0x20
        cells[16] = 0x10
        cells[17] = 0x10
        offset = 0
        while len(data) - offset >= RATE:
            cells[0] ^= data[offset]
            cells[1] ^= data[offset + 1]
            _permutation(cells)
            offset += RATE
        tail = data[offset:]
        if tail:
            cells[0] ^= tail[0]
            cells[1] ^= 0x80
        else:
            cells[0] ^= 0x80
        _permutation(cells)
        out = bytearray()
        out.extend(cells[0:2])
        for _ in range(7):
            _permutation(cells)
            out.extend(cells[0:2])
        return bytes(out)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()
