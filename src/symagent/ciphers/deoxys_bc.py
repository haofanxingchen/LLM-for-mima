"""Reference implementation of Deoxys-BC-256 and Deoxys-BC-384 tweakable block ciphers.

Follows the official TWEAKEY / Deoxys specification (Jean, Nikolic, Peyrin,
ASIACRYPT 2014 & JoC 2021):
- 128-bit block, AES SubBytes / ShiftRows / MixColumns round function
- 14 rounds for Deoxys-BC-256 (256-bit tweakey = TK1 || TK2)
- 16 rounds for Deoxys-BC-384 (384-bit tweakey = TK1 || TK2 || TK3)
- Exact byte permutation ``h = [1,6,11,12,5,10,15,0,9,14,3,4,13,2,7,8]``,
  LFSR2 on TK2, LFSR3 on TK3, and official 17-byte RCON sequence.
"""

from __future__ import annotations

from typing import List, Optional

from .base import BlockCipher

# Official FIPS 197 AES S-box & inverse S-box
AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
AES_INV_SBOX = [0] * 256
for _i, _v in enumerate(AES_SBOX):
    AES_INV_SBOX[_v] = _i

H_PERM = (1, 6, 11, 12, 5, 10, 15, 0, 9, 14, 3, 4, 13, 2, 7, 8)
RCON = (
    0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A, 0xD4,
    0xB3, 0x7D, 0xFA, 0xEF, 0xC5, 0x91, 0x39, 0x72,
)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _shift_rows(s: List[int]) -> List[int]:
    # Column-major AES state: s[col*4 + row]
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[c * 4 + r] = s[((c + r) % 4) * 4 + r]
    return out


def _inv_shift_rows(s: List[int]) -> List[int]:
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[c * 4 + r] = s[((c - r) % 4) * 4 + r]
    return out


def _mix_columns(s: List[int]) -> List[int]:
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c:4 * c + 4]
        out[4 * c + 0] = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
        out[4 * c + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
        out[4 * c + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
        out[4 * c + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)
    return out


def _inv_mix_columns(s: List[int]) -> List[int]:
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c:4 * c + 4]
        out[4 * c + 0] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
        out[4 * c + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
        out[4 * c + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
        out[4 * c + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return out


def _lfsr2(x: int) -> int:
    return ((x << 1) & 0xFE) | (((x >> 7) ^ (x >> 5)) & 1)


def _lfsr3(x: int) -> int:
    return ((x >> 1) & 0x7F) | (((x & 1) ^ ((x >> 6) & 1)) << 7)


def _permute_tk(tk: List[int]) -> List[int]:
    return [tk[H_PERM[i]] for i in range(16)]


def expand_tweakey(tweakey: bytes, rounds: int) -> List[List[int]]:
    """Expand 32-byte (Deoxys-BC-256) or 48-byte (Deoxys-BC-384) tweakey into ``rounds+1`` subtweakeys."""
    if len(tweakey) not in (32, 48):
        raise ValueError("Deoxys-BC tweakey must be 32 bytes (BC-256) or 48 bytes (BC-384)")
    tk1 = list(tweakey[:16])
    tk2 = list(tweakey[16:32])
    tk3 = list(tweakey[32:48]) if len(tweakey) == 48 else None
    stks: List[List[int]] = []
    for r in range(rounds + 1):
        rc = RCON[r]
        rc_state = [1, 2, 4, 8, rc, rc, rc, rc, 0, 0, 0, 0, 0, 0, 0, 0]
        if tk3 is None:
            stk = [tk1[i] ^ tk2[i] ^ rc_state[i] for i in range(16)]
        else:
            stk = [tk1[i] ^ tk2[i] ^ tk3[i] ^ rc_state[i] for i in range(16)]
        stks.append(stk)
        tk1 = _permute_tk(tk1)
        tk2 = [_lfsr2(b) for b in _permute_tk(tk2)]
        if tk3 is not None:
            tk3 = [_lfsr3(b) for b in _permute_tk(tk3)]
    return stks


class DeoxysBcCipher(BlockCipher):
    """Deoxys-BC-256 (14 rounds) / Deoxys-BC-384 (16 rounds) tweakable block cipher."""

    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes, tweak: bytes = b"",
                 variant: Optional[str] = None, rounds: Optional[int] = None):
        # Accept either full 32/48-byte tweakey in `key`, or 16-byte key + 16/32-byte tweak
        if len(key) in (32, 48) and not tweak:
            tweakey = key
        else:
            t_pad = tweak if tweak else (b"\x00" * 16)
            tweakey = t_pad + key  # TK1 = tweak, TK2 = key (or TK1=tweak, TK2||TK3=key)
            if len(tweakey) not in (32, 48):
                raise ValueError("Deoxys-BC requires 32-byte (BC-256) or 48-byte (BC-384) total tweakey")
        self.variant = variant or ("Deoxys-BC-384" if len(tweakey) == 48 else "Deoxys-BC-256")
        self.rounds = int(rounds) if rounds is not None else (16 if len(tweakey) == 48 else 14)
        self.stks = expand_tweakey(tweakey, self.rounds)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Deoxys-BC block must be 16 bytes")
        s = [block[i] ^ self.stks[0][i] for i in range(16)]
        for r in range(1, self.rounds + 1):
            s = [AES_SBOX[b] for b in s]
            s = _shift_rows(s)
            s = _mix_columns(s)
            stk = self.stks[r]
            s = [s[i] ^ stk[i] for i in range(16)]
        return bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Deoxys-BC block must be 16 bytes")
        s = list(block)
        for r in range(self.rounds, 0, -1):
            stk = self.stks[r]
            s = [s[i] ^ stk[i] for i in range(16)]
            s = _inv_mix_columns(s)
            s = _inv_shift_rows(s)
            s = [AES_INV_SBOX[b] for b in s]
        s = [s[i] ^ self.stks[0][i] for i in range(16)]
        return bytes(s)
