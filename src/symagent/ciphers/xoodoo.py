"""Reference implementation of the Xoodoo[12] permutation.

Xoodoo is a 384-bit permutation built from a 3x4 array of 32-bit lanes.
The implementation follows the Xoodoo cookbook.
"""

from __future__ import annotations

MASK32 = 0xFFFFFFFF
RC = [
    0x00000058, 0x00000038, 0x000003C0, 0x000000D0, 0x00000120, 0x00000014,
    0x00000060, 0x0000002C, 0x00000380, 0x000000F0, 0x000001A0, 0x00000012,
]


def _rol(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (32 - amount))) & MASK32


def _permutation(lanes: list[int]) -> None:
    for round_index in range(12):
        # theta
        p = [lanes[x] ^ lanes[x + 4] ^ lanes[x + 8] for x in range(4)]
        e = [
            _rol(p[(x - 1) % 4], 5) ^ _rol(p[(x - 1) % 4], 14)
            for x in range(4)
        ]
        for x in range(4):
            for y in range(3):
                lanes[x + 4 * y] ^= e[x]
        # rho west
        old = lanes[:]
        for x in range(4):
            lanes[x + 4] = old[((x - 1) % 4) + 4]
        for x in range(4):
            lanes[x + 8] = _rol(lanes[x + 8], 11)
        # iota
        lanes[0] ^= RC[round_index]
        # chi
        old = lanes[:]
        for x in range(4):
            for y in range(3):
                lanes[x + 4 * y] = old[x + 4 * y] ^ (
                    (~old[x + 4 * ((y + 1) % 3)]) & old[x + 4 * ((y + 2) % 3)]
                )
                lanes[x + 4 * y] &= MASK32
        # rho east
        for x in range(4):
            lanes[x + 4] = _rol(lanes[x + 4], 1)
        old = lanes[:]
        for x in range(4):
            lanes[x + 8] = _rol(old[((x - 2) % 4) + 8], 8)


class XoodooPermutation:
    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 48

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: str = "Xoodoo[12]", counter: int = 0):
        if key:
            raise ValueError("Xoodoo permutation does not take a key")

    def digest(self, data: bytes) -> bytes:
        if len(data) != 48:
            raise ValueError("Xoodoo input must be 48 bytes")
        lanes = [int.from_bytes(data[4 * i:4 * i + 4], "little") for i in range(12)]
        _permutation(lanes)
        return b"".join(lane.to_bytes(4, "little") for lane in lanes)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()
