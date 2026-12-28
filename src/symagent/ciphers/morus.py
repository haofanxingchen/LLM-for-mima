"""MORUS-1280-128 & MORUS-1280-256 AEAD reference implementation (CAESAR Finalist).

Follows Hongjun Wu & Tao Huang (MORUS v2, CAESAR Finalist):
- 1280-bit internal state: 5 x 256-bit rows (each row = 4 x 64-bit little-endian words)
- 16 initialization steps, 10 finalization steps, 128-bit authentication tag
- Famous for Ashur-Eichlseder-Mennink-Reyhanitabar (ASIACRYPT 2018) linear keystream
  correlation attack (bias 2^-76 on MORUS-1280-256).
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

MASK64 = 0xFFFFFFFFFFFFFFFF
_CONST_BYTES = bytes.fromhex(
    "000101020305080d1522375990e97962"
    "db3d18556dc22ff12011314273b528dd"
)
_CONST_WORDS = list(struct.unpack("<4Q", _CONST_BYTES))


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64


def _rotl_256_w(row: List[int], word_shift: int) -> List[int]:
    # Rotate 4x64-bit row left by word_shift * 64 bits
    s = word_shift % 4
    return [row[(i - s) % 4] for i in range(4)]


def _rotl_row(row: List[int], b: int) -> List[int]:
    return [_rol64(w, b) for w in row]


def _state_update(st: List[List[int]], m: List[int]) -> None:
    # Step 1
    for i in range(4):
        st[0][i] ^= st[3][i] ^ (st[1][i] & st[2][i])
    st[0] = _rotl_row(st[0], 13)
    st[3] = _rotl_256_w(st[3], 1)

    # Step 2
    for i in range(4):
        st[1][i] ^= m[i] ^ st[4][i] ^ (st[2][i] & st[3][i])
    st[1] = _rotl_row(st[1], 46)
    st[4] = _rotl_256_w(st[4], 2)

    # Step 3
    for i in range(4):
        st[2][i] ^= m[i] ^ st[0][i] ^ (st[3][i] & st[4][i])
    st[2] = _rotl_row(st[2], 38)
    st[0] = _rotl_256_w(st[0], 3)

    # Step 4
    for i in range(4):
        st[3][i] ^= m[i] ^ st[1][i] ^ (st[4][i] & st[0][i])
    st[3] = _rotl_row(st[3], 7)
    st[1] = _rotl_256_w(st[1], 2)

    # Step 5
    for i in range(4):
        st[4][i] ^= m[i] ^ st[2][i] ^ (st[0][i] & st[1][i])
    st[4] = _rotl_row(st[4], 4)
    st[2] = _rotl_256_w(st[2], 1)


def _keystream_words(st: List[List[int]]) -> List[int]:
    s1_rot = _rotl_256_w(st[1], 3)
    return [st[0][i] ^ s1_rot[i] ^ (st[2][i] & st[3][i]) for i in range(4)]


class Morus1280Cipher:
    """MORUS-1280-128 and MORUS-1280-256 CAESAR Finalist AEAD."""

    tag_bytes = 16
    block_bytes = 32

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) not in (16, 32):
            raise ValueError("MORUS-1280 requires a 16-byte or 32-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or (f"MORUS-1280-{len(key) * 8}")

    def _init_state(self) -> List[List[int]]:
        n_words = list(struct.unpack("<2Q", self.nonce)) + [0, 0]
        if len(self.key) == 16:
            k_words = list(struct.unpack("<2Q", self.key)) * 2
        else:
            k_words = list(struct.unpack("<4Q", self.key))
        st = [
            n_words,
            list(k_words),
            [MASK64] * 4,
            [0, 0, 0, 0],
            list(_CONST_WORDS),
        ]
        zero = [0, 0, 0, 0]
        for _ in range(16):
            _state_update(st, zero)
        for i in range(4):
            st[1][i] ^= k_words[i]
        return st

    def _finalize(self, st: List[List[int]], ad_len: int, msg_len: int) -> bytes:
        for i in range(4):
            st[4][i] ^= st[0][i]
        tmp = [ad_len * 8, msg_len * 8, 0, 0]
        for _ in range(10):
            _state_update(st, tmp)
        ks = _keystream_words(st)
        return struct.pack("<2Q", ks[0], ks[1])

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        st = self._init_state()
        for off in range(0, len(ad), 32):
            blk = ad[off : off + 32].ljust(32, b"\x00")
            _state_update(st, list(struct.unpack("<4Q", blk)))
        ct = bytearray()
        for off in range(0, len(plaintext), 32):
            raw = plaintext[off : off + 32]
            p_blk = raw.ljust(32, b"\x00")
            p_words = list(struct.unpack("<4Q", p_blk))
            ks = _keystream_words(st)
            c_bytes = struct.pack("<4Q", *(p_words[i] ^ ks[i] for i in range(4)))
            ct.extend(c_bytes[: len(raw)])
            _state_update(st, p_words)
        tag = self._finalize(st, len(ad), len(plaintext))
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        st = self._init_state()
        for off in range(0, len(ad), 32):
            blk = ad[off : off + 32].ljust(32, b"\x00")
            _state_update(st, list(struct.unpack("<4Q", blk)))
        pt = bytearray()
        for off in range(0, len(ciphertext), 32):
            raw = ciphertext[off : off + 32]
            ks_bytes = struct.pack("<4Q", *_keystream_words(st))
            p_raw = bytes(a ^ b for a, b in zip(raw, ks_bytes[: len(raw)]))
            pt.extend(p_raw)
            p_words = list(struct.unpack("<4Q", p_raw.ljust(32, b"\x00")))
            _state_update(st, p_words)
        if self._finalize(st, len(ad), len(ciphertext)) != tag:
            raise ValueError("MORUS-1280 authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("MORUS-1280 ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()
