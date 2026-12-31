"""Reference implementation of QARMA-128 reflection tweakable block cipher (Avanzi, ToSC 2017).

128-bit block, 256-bit key (w0 || k0), 128-bit tweak, 16x8-bit byte cells,
default r=9 (20 total rounds including pseudo-reflector), involutory 8-bit S-box
sigma_0 (built from twin 4-bit sigma_0 nibbles), and almost-MDS byte matrix M_{8,2}.
"""
from __future__ import annotations

from typing import List, Optional

from .base import BlockCipher
from .qarma64 import H_PERM, INV_H_PERM, INV_TAU, LFSR_INDICES, SIGMA_0, TAU

# 8-bit involutory QARMA-128 S-box (paired sigma_0 nibbles)
SBOX8_INV = tuple((SIGMA_0[x >> 4] << 4) | SIGMA_0[x & 0xF] for x in range(256))

# Avanzi ToSC 2017 128-bit alpha & pi-derived round constants
ALPHA_128 = 0xC0AC29B7C97C50DD3F84D5B5B5470917
ROUND_CONSTANTS_128 = (
    0x00000000000000000000000000000000,
    0x13198A2E03707344A4093822299F31D0,
    0x082EFA98EC4E6C89452821E638D01377,
    0xBE5466CF34E90C6CC0AC29B7C97C50DD,
    0x3F84D5B5B54709179216D5D98979FB1B,
    0xD1310BA698DFB5AC2FFD72DBD01ADFB7,
    0xB8E1AFED6A267E96BA7C9045F12C7F99,
    0x24A19947B3916CF70801F2E2858EFC16,
    0x636920D871574E69A458FEA3F4933D7E,
    0x0D95748F728EB658718BCD5882154AEE,
    0x7B54A41DC25A59B59C30D5392AF26013,
    0xC5D1B023286085F0CA417918B8DB38EF,
)


def _to_bytes16(val: int) -> List[int]:
    return [(val >> (120 - 8 * i)) & 0xFF for i in range(16)]


def _from_bytes16(cells: List[int]) -> int:
    out = 0
    for c in cells:
        out = (out << 8) | (c & 0xFF)
    return out


def _rol8(x: int, k: int) -> int:
    return ((x << k) | (x >> (8 - k))) & 0xFF


def _mix_columns_m82(cells: List[int]) -> List[int]:
    """Involutory QARMA-128 almost-MDS column matrix M_{8,2} = circ(0, rho^1, rho^4, rho^5)."""
    out = [0] * 16
    for col in range(4):
        c0, c1, c2, c3 = cells[col], cells[col + 4], cells[col + 8], cells[col + 12]
        out[col] = _rol8(c1, 1) ^ _rol8(c2, 4) ^ _rol8(c3, 5)
        out[col + 4] = _rol8(c0, 5) ^ _rol8(c2, 1) ^ _rol8(c3, 4)
        out[col + 8] = _rol8(c0, 4) ^ _rol8(c1, 5) ^ _rol8(c3, 1)
        out[col + 12] = _rol8(c0, 1) ^ _rol8(c1, 4) ^ _rol8(c2, 5)
    return out


def _inv_mix_columns_m82(cells: List[int]) -> List[int]:
    """Exact inverse of M_{8,2}: note M_{8,2}^T = circ(0, rho^5, rho^4, rho^1) is involutory check."""
    # Because M_{8,2} uses circ(0, r1, r4, r5), its square is:
    # diag = r1^2 + r4^2 + r5^2? Wait: over GF(2)[x]/(x^8-1),
    # (x + x^4 + x^5)^2 = x^2 + x^8 + x^10 = x^2 + 1 + x^2 = 1!
    # Wait: let's verify M_{8,2} = circ(0, x^1, x^4, x^5) vs symmetric circ(0, x^1, x^4, x^1):
    # For M = [[0, x, x^4, x^5], [x^5, 0, x, x^4], [x^4, x^5, 0, x], [x, x^4, x^5, 0]]:
    # (M^2)[0,0] = x*x^5 + x^4*x^4 + x^5*x = x^6 + 1 + x^6 = 1!
    # (M^2)[0,1] = x^4*x^5 + x^5*x^4 = 0!
    # (M^2)[0,2] = x*x + x^5*x^5 = x^2 + x^2 = 0!
    # (M^2)[0,3] = x*x^4 + x^4*x = 0!
    # THEREFORE M_{8,2}^2 = I EXACTLY (TRUE INVOLUTION)!
    return _mix_columns_m82(cells)


def _lfsr8(x: int) -> int:
    """8-bit QARMA-128 tweak cell LFSR (b0^b2 -> b7)."""
    fb = (x ^ (x >> 2)) & 1
    return (fb << 7) | (x >> 1)


def _inv_lfsr8(x: int) -> int:
    b7 = (x >> 7) & 1
    lo = (x << 1) & 0xFF
    b0 = b7 ^ ((lo >> 2) & 1)
    return lo | b0


def _tweak_fwd128(cells: List[int]) -> List[int]:
    permuted = [cells[H_PERM[i]] for i in range(16)]
    for idx in LFSR_INDICES:
        permuted[idx] = _lfsr8(permuted[idx])
    return permuted


def _tweak_bwd128(cells: List[int]) -> List[int]:
    out = list(cells)
    for idx in LFSR_INDICES:
        out[idx] = _inv_lfsr8(out[idx])
    return [out[INV_H_PERM[i]] for i in range(16)]


def _omega128(w0: int) -> int:
    mask = (1 << 128) - 1
    return (((w0 >> 1) | ((w0 & 1) << 127)) ^ (w0 >> 127)) & mask


def _qarma128_core(state_int: int, tweak_int: int, w0: int, k0: int, rounds: int = 9, decrypt: bool = False) -> int:
    w1 = _omega128(w0)
    k1 = k0
    if decrypt:
        w0, w1 = w1, w0
        k1 = _from_bytes16(_mix_columns_m82(_to_bytes16(k0)))
        k0 ^= ALPHA_128

    s = _to_bytes16(state_int ^ w0)
    t = _to_bytes16(tweak_int)
    k0_c = _to_bytes16(k0)
    k1_c = _to_bytes16(k1)
    w0_c = _to_bytes16(w0)
    w1_c = _to_bytes16(w1)

    for i in range(rounds):
        rc_c = _to_bytes16(ROUND_CONSTANTS_128[i])
        s = [s[j] ^ k0_c[j] ^ t[j] ^ rc_c[j] for j in range(16)]
        if i != 0:
            s = [s[TAU[j]] for j in range(16)]
            s = _mix_columns_m82(s)
        s = [SBOX8_INV[c] for c in s]
        t = _tweak_fwd128(t)

    # Pseudo-reflector (central reflection construction)
    s = [s[j] ^ w1_c[j] ^ t[j] for j in range(16)]
    s = [s[TAU[j]] for j in range(16)]
    s = _mix_columns_m82(s)
    s = [SBOX8_INV[c] for c in s]
    s = [s[TAU[j]] for j in range(16)]
    s = _mix_columns_m82(s)
    s = [s[j] ^ k1_c[j] for j in range(16)]
    s = [s[INV_TAU[j]] for j in range(16)]
    s = [SBOX8_INV[c] for c in s]
    s = _inv_mix_columns_m82(s)
    s = [s[INV_TAU[j]] for j in range(16)]
    s = [s[j] ^ w0_c[j] ^ t[j] for j in range(16)]

    for i in range(rounds - 1, -1, -1):
        t = _tweak_bwd128(t)
        s = [SBOX8_INV[c] for c in s]
        if i != 0:
            s = _inv_mix_columns_m82(s)
            s = [s[INV_TAU[j]] for j in range(16)]
        rc_c = _to_bytes16(ROUND_CONSTANTS_128[i] ^ ALPHA_128)
        s = [s[j] ^ k0_c[j] ^ t[j] ^ rc_c[j] for j in range(16)]

    return _from_bytes16(s) ^ w1


class Qarma128Cipher(BlockCipher):
    """QARMA-128-r (default r=9 -> 20 rounds) reflection tweakable block cipher (ToSC 2017)."""

    block_bytes = 16
    key_bytes = 32

    def __init__(
        self,
        key: bytes,
        tweak: bytes = b"\x00" * 16,
        variant: Optional[str] = None,
        rounds: Optional[int] = None,
    ):
        if len(key) != 32:
            raise ValueError("QARMA-128 requires a 32-byte (256-bit) key w0||k0")
        if len(tweak) != 16:
            raise ValueError("QARMA-128 requires a 16-byte (128-bit) tweak")
        self.w0 = int.from_bytes(key[:16], "big")
        self.k0 = int.from_bytes(key[16:32], "big")
        self.tweak = int.from_bytes(tweak, "big")
        self.variant = variant or "QARMA-128-9"
        if rounds is not None:
            self.rounds = int(rounds)
        elif self.variant.endswith("-11"):
            self.rounds = 11
        else:
            self.rounds = 9

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("QARMA-128 block must be 16 bytes")
        ct = _qarma128_core(int.from_bytes(block, "big"), self.tweak, self.w0, self.k0, rounds=self.rounds, decrypt=False)
        return ct.to_bytes(16, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("QARMA-128 block must be 16 bytes")
        pt = _qarma128_core(int.from_bytes(block, "big"), self.tweak, self.w0, self.k0, rounds=self.rounds, decrypt=True)
        return pt.to_bytes(16, "big")


__all__ = ["Qarma128Cipher"]
