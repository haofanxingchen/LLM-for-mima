"""Reference implementation of PRESENT-80 / PRESENT-128.

The implementation follows Bogdanov et al., "PRESENT: An Ultra-Lightweight
Block Cipher", CHES 2007.  It is intentionally written for clarity, not speed.
"""

from __future__ import annotations

from .base import BlockCipher

MASK64 = (1 << 64) - 1

SBOX = [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2]
SBOX_INV = [0] * 16
for _i, _v in enumerate(SBOX):
    SBOX_INV[_v] = _i


def _perm_table() -> list[int]:
    """PRESENT pLayer, using MSB-first bit indices 0..63."""
    table = []
    for i in range(64):
        table.append(63 if i == 63 else (16 * i) % 63)
    return table


P_TABLE = _perm_table()
P_INV_TABLE = [0] * 64
for _i, _j in enumerate(P_TABLE):
    P_INV_TABLE[_j] = _i


def _apply_perm(state: int, table: list[int]) -> int:
    out = 0
    for i in range(64):
        if (state >> (63 - i)) & 1:
            out |= 1 << (63 - table[i])
    return out


def p_layer(state: int) -> int:
    return _apply_perm(state, P_TABLE)


def p_layer_inv(state: int) -> int:
    return _apply_perm(state, P_INV_TABLE)


def sbox_layer(state: int) -> int:
    out = 0
    for i in range(16):
        out |= SBOX[(state >> (4 * i)) & 0xF] << (4 * i)
    return out


def sbox_layer_inv(state: int) -> int:
    out = 0
    for i in range(16):
        out |= SBOX_INV[(state >> (4 * i)) & 0xF] << (4 * i)
    return out


def key_schedule(key: bytes) -> list[int]:
    if len(key) not in (10, 16):
        raise ValueError("PRESENT key must be 10 or 16 bytes")
    kbits = len(key) * 8
    state = int.from_bytes(key, "big")
    mask = (1 << kbits) - 1
    counter_shift = 15 if kbits == 80 else 62
    top_shift = kbits - 4
    round_keys: list[int] = []
    for r in range(1, 32):
        round_keys.append((state >> (kbits - 64)) & MASK64)
        state = ((state << 61) | (state >> (kbits - 61))) & mask
        top = (state >> top_shift) & 0xF
        state = (state & ~(0xF << top_shift)) | (SBOX[top] << top_shift)
        state ^= r << counter_shift
    round_keys.append((state >> (kbits - 64)) & MASK64)
    return round_keys


class PresentCipher(BlockCipher):
    block_bytes = 8

    def __init__(self, key: bytes, rounds: int | None = None):
        self.key_bytes = len(key)
        self.round_keys = key_schedule(key)
        # ``rounds=None`` keeps the standard full cipher (31 full rounds +
        # final key).  A positive value is a reduced-round variant used by
        # games/teaching: exactly r addRoundKey-S-pLayer rounds, no final key.
        self.rounds = None if rounds is None else max(1, min(int(rounds), 31))

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("PRESENT block must be 8 bytes")
        state = int.from_bytes(block, "big")
        if self.rounds is None:
            for r in range(31):
                state ^= self.round_keys[r]
                state = p_layer(sbox_layer(state))
            state ^= self.round_keys[31]
        else:
            for r in range(self.rounds):
                state ^= self.round_keys[r]
                state = p_layer(sbox_layer(state))
        return state.to_bytes(8, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("PRESENT block must be 8 bytes")
        state = int.from_bytes(block, "big")
        if self.rounds is None:
            state ^= self.round_keys[31]
            for r in range(30, -1, -1):
                state = sbox_layer_inv(p_layer_inv(state))
                state ^= self.round_keys[r]
        else:
            for r in range(self.rounds - 1, -1, -1):
                state = sbox_layer_inv(p_layer_inv(state))
                state ^= self.round_keys[r]
        return state.to_bytes(8, "big")
