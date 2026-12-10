"""Reference implementation of the SPARX family.

SPARX is an ARX-based lightweight block cipher family.  The implementation
follows the official reference code and supports SPARX-64/128,
SPARX-128/128 and SPARX-128/256.
"""

from __future__ import annotations

from .base import BlockCipher

MASK16 = 0xFFFF


def _rol(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (16 - amount))) & MASK16


def _ror(value: int, amount: int) -> int:
    return ((value >> amount) | (value << (16 - amount))) & MASK16


def _a(left: int, right: int) -> tuple[int, int]:
    left = (_rol(left, 9) + right) & MASK16
    right = _rol(right, 2) ^ left
    return left, right


def _a_inv(left: int, right: int) -> tuple[int, int]:
    right ^= left
    right = _ror(right, 2)
    left = (left - right) & MASK16
    left = _ror(left, 9)
    return left, right


def _l2(state: list[int]) -> None:
    tmp = _rol(state[0] ^ state[1], 8)
    state[2] ^= state[0] ^ tmp
    state[3] ^= state[1] ^ tmp
    state[0], state[2] = state[2], state[0]
    state[1], state[3] = state[3], state[1]


def _l2_inv(state: list[int]) -> None:
    state[0], state[2] = state[2], state[0]
    state[1], state[3] = state[3], state[1]
    tmp = _rol(state[0] ^ state[1], 8)
    state[2] ^= state[0] ^ tmp
    state[3] ^= state[1] ^ tmp


def _l4(state: list[int]) -> None:
    tmp = _rol(state[0] ^ state[1] ^ state[2] ^ state[3], 8)
    state[4] ^= state[2] ^ tmp
    state[5] ^= state[1] ^ tmp
    state[6] ^= state[0] ^ tmp
    state[7] ^= state[3] ^ tmp
    for i in range(4):
        state[i], state[i + 4] = state[i + 4], state[i]


def _l4_inv(state: list[int]) -> None:
    for i in range(4):
        state[i], state[i + 4] = state[i + 4], state[i]
    tmp = _rol(state[0] ^ state[1] ^ state[2] ^ state[3], 8)
    state[4] ^= state[2] ^ tmp
    state[5] ^= state[1] ^ tmp
    state[6] ^= state[0] ^ tmp
    state[7] ^= state[3] ^ tmp


def _k_perm_64_128(key: list[int], constant: int) -> None:
    key[0], key[1] = _a(key[0], key[1])
    key[2] = (key[2] + key[0]) & MASK16
    key[3] = (key[3] + key[1]) & MASK16
    key[7] = (key[7] + constant) & MASK16
    tmp0, tmp1 = key[6], key[7]
    for i in range(7, 1, -1):
        key[i] = key[i - 2]
    key[0], key[1] = tmp0, tmp1


def _k_perm_128_128(key: list[int], constant: int) -> None:
    key[0], key[1] = _a(key[0], key[1])
    key[2] = (key[2] + key[0]) & MASK16
    key[3] = (key[3] + key[1]) & MASK16
    key[4], key[5] = _a(key[4], key[5])
    key[6] = (key[6] + key[4]) & MASK16
    key[7] = (key[7] + key[5] + constant) & MASK16
    tmp0, tmp1 = key[6], key[7]
    for i in range(7, 1, -1):
        key[i] = key[i - 2]
    key[0], key[1] = tmp0, tmp1


def _k_perm_128_256(key: list[int], constant: int) -> None:
    key[0], key[1] = _a(key[0], key[1])
    key[2] = (key[2] + key[0]) & MASK16
    key[3] = (key[3] + key[1]) & MASK16
    key[8], key[9] = _a(key[8], key[9])
    key[10] = (key[10] + key[8]) & MASK16
    key[11] = (key[11] + key[9] + constant) & MASK16
    tmp = key[10:16]
    for i in range(15, 5, -1):
        key[i] = key[i - 6]
    key[0:6] = tmp


_VARIANTS = {
    "SPARX-64/128": (2, 8, 3, 4, _l2, _l2_inv, _k_perm_64_128),
    "SPARX-128/128": (4, 8, 4, 4, _l4, _l4_inv, _k_perm_128_128),
    "SPARX-128/256": (4, 10, 4, 8, _l4, _l4_inv, _k_perm_128_256),
}


def _words(data: bytes) -> list[int]:
    return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2)]


class SparxCipher(BlockCipher):
    def __init__(self, key: bytes, variant: str = "SPARX-64/128"):
        if variant not in _VARIANTS:
            raise ValueError(f"unknown SPARX variant {variant}")
        branches, steps, rounds_per_step, key_words, self._l, self._l_inv, perm = _VARIANTS[variant]
        self.variant = variant
        self.branches = branches
        self.steps = steps
        self.rounds_per_step = rounds_per_step
        self.block_bytes = branches * 4
        self.key_bytes = key_words * 4
        if len(key) != self.key_bytes:
            raise ValueError(f"{variant} key must be {self.key_bytes} bytes")
        master = _words(key)
        self.subkeys = []
        for constant in range(branches * steps + 1):
            self.subkeys.append(master[:2 * rounds_per_step])
            perm(master, constant + 1)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"{self.variant} block must be {self.block_bytes} bytes")
        state = _words(block)
        for step in range(self.steps):
            for branch in range(self.branches):
                for round_no in range(self.rounds_per_step):
                    key = self.subkeys[self.branches * step + branch]
                    state[2 * branch] ^= key[2 * round_no]
                    state[2 * branch + 1] ^= key[2 * round_no + 1]
                    left, right = _a(state[2 * branch], state[2 * branch + 1])
                    state[2 * branch], state[2 * branch + 1] = left, right
            self._l(state)
        final_key = self.subkeys[self.branches * self.steps]
        for branch in range(self.branches):
            state[2 * branch] ^= final_key[2 * branch]
            state[2 * branch + 1] ^= final_key[2 * branch + 1]
        return b"".join(word.to_bytes(2, "big") for word in state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError(f"{self.variant} block must be {self.block_bytes} bytes")
        state = _words(block)
        final_key = self.subkeys[self.branches * self.steps]
        for branch in range(self.branches):
            state[2 * branch] ^= final_key[2 * branch]
            state[2 * branch + 1] ^= final_key[2 * branch + 1]
        for step in range(self.steps - 1, -1, -1):
            self._l_inv(state)
            for branch in range(self.branches):
                for round_no in range(self.rounds_per_step - 1, -1, -1):
                    key = self.subkeys[self.branches * step + branch]
                    left, right = _a_inv(state[2 * branch], state[2 * branch + 1])
                    state[2 * branch] = left ^ key[2 * round_no]
                    state[2 * branch + 1] = right ^ key[2 * round_no + 1]
        return b"".join(word.to_bytes(2, "big") for word in state)
