"""Reference implementation of KIASU-BC (Jean-Nikolic-Peyrin CAESAR TWEAKEY TBC).

128-bit tweakable block cipher with 128-bit key and 64-bit tweak (10 rounds):
identical to AES-128 except that at every AddRoundKey step (rounds 0..10), the
64-bit tweak T = (t0..t7) is XORed into the upper two rows of the 4x4 byte state
(indices 0,1, 4,5, 8,9, 12,13). When T = 0, KIASU-BC equals FIPS 197 AES-128
bit-for-bit.
"""

from __future__ import annotations

from typing import List, Optional

from .groestl import AES_SBOX

_INV_SBOX = [0] * 256
for _i, _v in enumerate(AES_SBOX):
    _INV_SBOX[_v] = _i

_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
_SR = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
_ISR = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _expand_key(key: bytes) -> List[List[int]]:
    w = [list(key[4 * i : 4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [AES_SBOX[t[1]] ^ _RCON[i // 4], AES_SBOX[t[2]], AES_SBOX[t[3]], AES_SBOX[t[0]]]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [[b for col in w[4 * r : 4 * r + 4] for b in col] for r in range(11)]


def _pad_tweak64(tweak: bytes) -> List[int]:
    """Place 8-byte tweak into upper 2 rows of 4x4 column-major AES state."""
    if len(tweak) != 8:
        raise ValueError("KIASU-BC tweak must be 8 bytes (64 bits)")
    out = [0] * 16
    for c in range(4):
        out[4 * c] = tweak[2 * c]
        out[4 * c + 1] = tweak[2 * c + 1]
    return out


def _mc(s: List[int]) -> List[int]:
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
        out[4 * c] = _gmul(2, a0) ^ _gmul(3, a1) ^ a2 ^ a3
        out[4 * c + 1] = a0 ^ _gmul(2, a1) ^ _gmul(3, a2) ^ a3
        out[4 * c + 2] = a0 ^ a1 ^ _gmul(2, a2) ^ _gmul(3, a3)
        out[4 * c + 3] = _gmul(3, a0) ^ a1 ^ a2 ^ _gmul(2, a3)
    return out


def _imc(s: List[int]) -> List[int]:
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
        out[4 * c] = _gmul(14, a0) ^ _gmul(11, a1) ^ _gmul(13, a2) ^ _gmul(9, a3)
        out[4 * c + 1] = _gmul(9, a0) ^ _gmul(14, a1) ^ _gmul(11, a2) ^ _gmul(13, a3)
        out[4 * c + 2] = _gmul(13, a0) ^ _gmul(9, a1) ^ _gmul(14, a2) ^ _gmul(11, a3)
        out[4 * c + 3] = _gmul(11, a0) ^ _gmul(13, a1) ^ _gmul(9, a2) ^ _gmul(14, a3)
    return out


class KiasuBcCipher:
    """CAESAR KIASU-BC tweakable block cipher (128-bit block, 128-bit key, 64-bit tweak)."""

    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes, tweak: bytes = b"", variant: Optional[str] = None):
        if len(key) != 16:
            raise ValueError("KIASU-BC requires a 16-byte key")
        self.key = key
        self.tweak = tweak if tweak else bytes(8)
        self.variant = variant or "KIASU-BC"
        self.rks = _expand_key(key)
        self.t_state = _pad_tweak64(self.tweak)

    def encrypt_block(self, block: bytes) -> bytes:
        s = [block[i] ^ self.rks[0][i] ^ self.t_state[i] for i in range(16)]
        for r in range(1, 10):
            s = [AES_SBOX[b] for b in s]
            s = [s[idx] for idx in _SR]
            s = _mc(s)
            s = [s[i] ^ self.rks[r][i] ^ self.t_state[i] for i in range(16)]
        s = [AES_SBOX[b] for b in s]
        s = [s[idx] for idx in _SR]
        s = [s[i] ^ self.rks[10][i] ^ self.t_state[i] for i in range(16)]
        return bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        s = [block[i] ^ self.rks[10][i] ^ self.t_state[i] for i in range(16)]
        for r in range(9, 0, -1):
            s = [s[idx] for idx in _ISR]
            s = [_INV_SBOX[b] for b in s]
            s = [s[i] ^ self.rks[r][i] ^ self.t_state[i] for i in range(16)]
            s = _imc(s)
        s = [s[idx] for idx in _ISR]
        s = [_INV_SBOX[b] for b in s]
        s = [s[i] ^ self.rks[0][i] ^ self.t_state[i] for i in range(16)]
        return bytes(s)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
