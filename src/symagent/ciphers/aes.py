"""AES reference adapters.

Two implementations live here:

* ``AesCipher`` - the original PyCryptodome-backed full AES implementation
  (AES-128/192/256), used for official known-answer tests;
* pure-Python AES-128/192/256 helpers with explicit round count and AES-128
  key-schedule inversion, used by reduced-round cryptanalysis (e.g. the
  Square integral attack in ``analysis/aes_integral.py``).

Reduced-round convention (matching FIPS-197 full AES): ``rounds`` rounds are
executed; the first ``rounds - 1`` rounds are full AES rounds and the final
round omits MixColumns.  ``final_mixcolumns=True`` forces MixColumns in the
last round, which is useful for the classic 3-full-round integral
distinguisher.  With ``rounds=None`` the full round count for the key size is
used: AES-128=10, AES-192=12, AES-256=14.
"""

from __future__ import annotations

from typing import List, Optional

from Crypto.Cipher import AES

from .base import BlockCipher

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)
INV_SBOX = bytes(SBOX.index(i) for i in range(256))
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


_KEY_ROUNDS = {16: (4, 10), 24: (6, 12), 32: (8, 14)}


def key_rounds(key_length: int) -> tuple[int, int]:
    """Return ``(Nk, full_rounds)`` for an AES key length."""
    if key_length not in _KEY_ROUNDS:
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    return _KEY_ROUNDS[key_length]


def default_rounds(key_length: int) -> int:
    return key_rounds(key_length)[1]


def _check_block_key(block: bytes, key: bytes, rounds: Optional[int] = None) -> int:
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    nk, max_rounds = key_rounds(len(key))
    rounds_value = max_rounds if rounds is None else int(rounds)
    if not 1 <= rounds_value <= max_rounds:
        raise ValueError(
            f"rounds must be between 1 and {max_rounds} for {len(key) * 8}-bit AES key"
        )
    return rounds_value


def xtime(value: int) -> int:
    value &= 0xFF
    return ((value << 1) ^ 0x1B) & 0xFF if value & 0x80 else (value << 1) & 0xFF


def gf_mul(a: int, b: int) -> int:
    a &= 0xFF
    b &= 0xFF
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = xtime(a)
        b >>= 1
    return out


def _phrase(word: List[int]) -> List[int]:
    return [SBOX[word[(i + 1) % 4]] for i in range(4)]


def expand_key(key: bytes, rounds: Optional[int] = None) -> List[bytes]:
    """Expand an AES-128/192/256 key into ``rounds + 1`` round keys.

    Implements the standard FIPS-197 key expansion for Nk=4/6/8, including the
    extra SubWord step for AES-256 (``i % Nk == 4``).  ``rounds`` defaults to
    the full round count (10/12/14) and must not exceed it.
    """
    nk, max_rounds = key_rounds(len(key))
    rounds_value = max_rounds if rounds is None else int(rounds)
    if not 1 <= rounds_value <= max_rounds:
        raise ValueError(
            f"rounds must be between 1 and {max_rounds} for {len(key) * 8}-bit AES key"
        )
    words: List[List[int]] = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    total_words = 4 * (rounds_value + 1)
    for i in range(nk, total_words):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = _phrase(temp)
            temp[0] ^= RCON[i // nk - 1]
        elif nk == 8 and i % nk == 4:
            temp = [SBOX[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    round_keys: List[bytes] = []
    for r in range(rounds_value + 1):
        chunk: List[int] = []
        for w in words[4 * r:4 * r + 4]:
            chunk.extend(w)
        round_keys.append(bytes(chunk))
    return round_keys


def expand_key_128(key: bytes, rounds: int = 10) -> List[bytes]:
    """Backward-compatible AES-128 key expansion (``rounds`` 1..10)."""
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    return expand_key(key, rounds)


def invert_key_schedule_128(last_round_key: bytes, rounds: int = 10) -> bytes:
    """Recover the AES-128 master key from the last round key.

    Standard AES-128 key expansion is reversible word by word:
    ``w[i-4] = w[i] XOR temp(w[i-1])``.  Walking backwards from the last
    round key recovers every word of the master key.
    """
    if len(last_round_key) != 16:
        raise ValueError("AES-128 round key must be 16 bytes")
    if not 1 <= int(rounds) <= 10:
        raise ValueError("rounds must be between 1 and 10 for AES-128")
    rounds = int(rounds)
    words: List[List[int] | None] = [None] * (4 * (rounds + 1))
    for k in range(4):
        words[4 * rounds + k] = list(last_round_key[4 * k:4 * k + 4])
    for i in range(4 * rounds + 3, 3, -1):
        prev = words[i - 1]
        cur = words[i]
        assert prev is not None and cur is not None
        temp = list(prev)
        if i % 4 == 0:
            temp = _phrase(temp)
            temp[0] ^= RCON[i // 4 - 1]
        words[i - 4] = [cur[j] ^ temp[j] for j in range(4)]
    master: List[int] = []
    for k in range(4):
        word = words[k]
        assert word is not None
        master.extend(word)
    return bytes(master)


def sub_bytes(state: List[int]) -> List[int]:
    return [SBOX[b] for b in state]


def inv_sub_bytes(state: List[int]) -> List[int]:
    return [INV_SBOX[b] for b in state]


def shift_rows(state: List[int]) -> List[int]:
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = state[4 * ((c + r) % 4) + r]
    return out


def inv_shift_rows(state: List[int]) -> List[int]:
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = state[4 * ((c - r) % 4) + r]
    return out


def mix_columns(state: List[int]) -> List[int]:
    out = list(state)
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = state[i:i + 4]
        out[i] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3
        out[i + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3
        out[i + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3)
        out[i + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2)
    return out


def inv_mix_columns(state: List[int]) -> List[int]:
    out = list(state)
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = state[i:i + 4]
        out[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9)
        out[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13)
        out[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11)
        out[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14)
    return out


def _add_round_key(state: List[int], round_key: bytes) -> List[int]:
    return [state[i] ^ round_key[i] for i in range(16)]


def encrypt_block(plaintext: bytes, key: bytes, rounds: Optional[int] = None,
                  *, final_mixcolumns: bool = False) -> bytes:
    """Pure-Python AES-128/192/256 with configurable reduced round count."""
    rounds_value = _check_block_key(plaintext, key, rounds)
    round_keys = expand_key(key, rounds_value)
    state = _add_round_key(list(plaintext), round_keys[0])
    for r in range(1, rounds_value + 1):
        state = sub_bytes(state)
        state = shift_rows(state)
        if r < rounds_value or final_mixcolumns:
            state = mix_columns(state)
        state = _add_round_key(state, round_keys[r])
    return bytes(state)


def decrypt_block(ciphertext: bytes, key: bytes, rounds: Optional[int] = None,
                  *, final_mixcolumns: bool = False) -> bytes:
    """Inverse of :func:`encrypt_block` for the same key size/round convention."""
    rounds_value = _check_block_key(ciphertext, key, rounds)
    round_keys = expand_key(key, rounds_value)
    state = _add_round_key(list(ciphertext), round_keys[rounds_value])
    for r in range(rounds_value, 0, -1):
        if r < rounds_value or final_mixcolumns:
            state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = _add_round_key(state, round_keys[r - 1])
    return bytes(state)


def encrypt_hex(plaintext_hex: str, key_hex: str, rounds: Optional[int] = None,
                *, final_mixcolumns: bool = False) -> str:
    return encrypt_block(
        bytes.fromhex(plaintext_hex), bytes.fromhex(key_hex), rounds,
        final_mixcolumns=final_mixcolumns,
    ).hex()


def decrypt_hex(ciphertext_hex: str, key_hex: str, rounds: Optional[int] = None,
                *, final_mixcolumns: bool = False) -> str:
    return decrypt_block(
        bytes.fromhex(ciphertext_hex), bytes.fromhex(key_hex), rounds,
        final_mixcolumns=final_mixcolumns,
    ).hex()


class AesCipher(BlockCipher):
    """Full AES-128/192/256 backed by PyCryptodome."""

    block_bytes = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24 or 32 bytes")
        self.key_bytes = len(key)
        self.key = key

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        return AES.new(self.key, AES.MODE_ECB).encrypt(block)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        return AES.new(self.key, AES.MODE_ECB).decrypt(block)


class AesReducedCipher(BlockCipher):
    """Pure-Python AES-128/192/256 with a selectable (reduced) round count."""

    block_bytes = 16

    def __init__(self, key: bytes, rounds: Optional[int] = None,
                 *, final_mixcolumns: bool = False):
        _, max_rounds = key_rounds(len(key))
        rounds_value = max_rounds if rounds is None else int(rounds)
        if not 1 <= rounds_value <= max_rounds:
            raise ValueError(
                f"rounds must be between 1 and {max_rounds} for {len(key) * 8}-bit AES key"
            )
        self.key = key
        self.key_bytes = len(key)
        self.rounds = rounds_value
        self.final_mixcolumns = bool(final_mixcolumns)

    def encrypt_block(self, block: bytes) -> bytes:
        return encrypt_block(
            block, self.key, self.rounds,
            final_mixcolumns=self.final_mixcolumns,
        )

    def decrypt_block(self, block: bytes) -> bytes:
        return decrypt_block(
            block, self.key, self.rounds,
            final_mixcolumns=self.final_mixcolumns,
        )
