"""TinyJAMBU-128 (NIST Lightweight Cryptography Finalist, Wu & Huang).

Ultra-lightweight 128-bit keyed NLFSR permutation AEAD (P_640 / P_1024),
64-bit authentication tag, 96-bit nonce, 128-bit key.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

MASK32 = 0xFFFFFFFF


def state_update(state: List[int], key_words: List[int], steps: int) -> None:
    """Update the 128-bit TinyJAMBU NLFSR state (4 x 32-bit words) by `steps` (multiple of 32)."""
    klen = len(key_words)
    for i in range(steps // 32):
        t1 = (state[1] >> 15) | ((state[2] << 17) & MASK32)  # s_47
        t2 = (state[2] >> 6) | ((state[3] << 26) & MASK32)   # s_70
        t3 = (state[2] >> 21) | ((state[3] << 11) & MASK32)  # s_85
        t4 = (state[2] >> 27) | ((state[3] << 5) & MASK32)   # s_91
        feedback = (state[0] ^ t1 ^ (~(t2 & t3) & MASK32) ^ t4 ^ key_words[i % klen]) & MASK32
        state[0], state[1], state[2], state[3] = state[1], state[2], state[3], feedback


class TinyJambuCipher:
    """TinyJAMBU-128 AEAD (NIST LWC Finalist v2)."""

    block_bytes = 4
    key_bytes = 16
    nonce_bytes = 12

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) != 16:
            raise ValueError("TinyJAMBU-128 key must be 16 bytes")
        self.key = key
        self.nonce = nonce if nonce else bytes(12)
        if len(self.nonce) != 12:
            raise ValueError("TinyJAMBU-128 nonce must be 12 bytes")
        self.variant = variant or "TinyJAMBU-128"
        self.key_words = list(struct.unpack("<4I", key))

    def _init_state(self, aad: bytes) -> List[int]:
        s = [0, 0, 0, 0]
        # Key setup: P_1024
        state_update(s, self.key_words, 1024)
        # Nonce setup: 3 x 32-bit words with frame bits 0x10 and P_640
        n_words = struct.unpack("<3I", self.nonce)
        for nw in n_words:
            s[1] ^= 0x10
            state_update(s, self.key_words, 640)
            s[3] ^= nw
        # Process AAD: frame bits 0x30 and P_640
        offset = 0
        while offset + 4 <= len(aad):
            s[1] ^= 0x30
            state_update(s, self.key_words, 640)
            s[3] ^= struct.unpack_from("<I", aad, offset)[0]
            offset += 4
        if offset < len(aad):
            rem = aad[offset:]
            s[1] ^= 0x30
            state_update(s, self.key_words, 640)
            s[3] ^= int.from_bytes(rem, "little")
            s[1] ^= len(rem)
        return s

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        s = self._init_state(aad)
        ct = bytearray()
        offset = 0
        while offset + 4 <= len(plaintext):
            s[1] ^= 0x50
            state_update(s, self.key_words, 1024)
            m_word = struct.unpack_from("<I", plaintext, offset)[0]
            s[3] ^= m_word
            ct.extend(struct.pack("<I", (s[2] ^ m_word) & MASK32))
            offset += 4
        if offset < len(plaintext):
            rem = plaintext[offset:]
            s[1] ^= 0x50
            state_update(s, self.key_words, 1024)
            m_val = int.from_bytes(rem, "little")
            s[3] ^= m_val
            c_val = (s[2] ^ m_val) & ((1 << (8 * len(rem))) - 1)
            ct.extend(c_val.to_bytes(len(rem), "little"))
            s[1] ^= len(rem)
        # Finalization: 64-bit tag
        s[1] ^= 0x70
        state_update(s, self.key_words, 1024)
        t0 = s[2]
        s[1] ^= 0x70
        state_update(s, self.key_words, 640)
        t1 = s[2]
        return bytes(ct), struct.pack("<2I", t0, t1)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        s = self._init_state(aad)
        pt = bytearray()
        offset = 0
        while offset + 4 <= len(ciphertext):
            s[1] ^= 0x50
            state_update(s, self.key_words, 1024)
            c_word = struct.unpack_from("<I", ciphertext, offset)[0]
            m_word = (s[2] ^ c_word) & MASK32
            s[3] ^= m_word
            pt.extend(struct.pack("<I", m_word))
            offset += 4
        if offset < len(ciphertext):
            rem = ciphertext[offset:]
            s[1] ^= 0x50
            state_update(s, self.key_words, 1024)
            c_val = int.from_bytes(rem, "little")
            m_val = (s[2] ^ c_val) & ((1 << (8 * len(rem))) - 1)
            s[3] ^= m_val
            pt.extend(m_val.to_bytes(len(rem), "little"))
            s[1] ^= len(rem)
        s[1] ^= 0x70
        state_update(s, self.key_words, 1024)
        t0 = s[2]
        s[1] ^= 0x70
        state_update(s, self.key_words, 640)
        t1 = s[2]
        if struct.pack("<2I", t0, t1) != tag:
            raise ValueError("TinyJAMBU authentication tag mismatch")
        return bytes(pt)

    def encrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        ct, tag = self.seal(data, aad)
        return ct + tag

    def decrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < 8:
            raise ValueError("ciphertext too short")
        return self.open(data[:-8], data[-8:], aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
