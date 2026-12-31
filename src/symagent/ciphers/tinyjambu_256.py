"""Reference implementation of TinyJAMBU-256 v2 (NIST LWC Finalist, Wu & Huang).

256-bit post-quantum key variant of TinyJAMBU 128-bit keyed NLFSR permutation AEAD:
- 256-bit key (8 x 32-bit little-endian words), 96-bit nonce, 64-bit tag;
- Official NIST LWC v2 step schedule: P_1280 for key setup, plaintext encryption,
  and first finalization step; P_640 for nonce setup, AAD absorption, and second tag word.
"""
from __future__ import annotations

import hmac
import struct
from typing import List, Optional, Tuple

from .tinyjambu import MASK32, state_update


class TinyJambu256Cipher:
    """TinyJAMBU-256 AEAD (32B key, 12B nonce, 8B tag, P_1280/P_640 NLFSR)."""

    block_bytes = 4
    key_bytes = 32
    nonce_bytes = 12
    tag_bytes = 8
    rounds = 1280

    def __init__(self, key: bytes, nonce: bytes = bytes(12), variant: Optional[str] = None, counter: int = 0):
        self.key = (bytes(key) + bytes(32))[:32]
        self.nonce = (bytes(nonce) + bytes(12))[:12]
        self.variant = variant or "TinyJAMBU-256"
        self.key_words = list(struct.unpack("<8I", self.key))

    def _init_state(self, aad: bytes) -> List[int]:
        s = [0, 0, 0, 0]
        state_update(s, self.key_words, 1280)
        for nw in struct.unpack("<3I", self.nonce):
            s[1] ^= 0x10
            state_update(s, self.key_words, 640)
            s[3] ^= nw
        off = 0
        while off + 4 <= len(aad):
            s[1] ^= 0x30
            state_update(s, self.key_words, 640)
            s[3] ^= struct.unpack_from("<I", aad, off)[0]
            off += 4
        if off < len(aad):
            rem = aad[off:]
            s[1] ^= 0x30
            state_update(s, self.key_words, 640)
            s[3] ^= int.from_bytes(rem, "little")
            s[1] ^= len(rem)
        return s

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        s = self._init_state(aad)
        ct = bytearray()
        off = 0
        while off + 4 <= len(plaintext):
            s[1] ^= 0x50
            state_update(s, self.key_words, 1280)
            mw = struct.unpack_from("<I", plaintext, off)[0]
            s[3] ^= mw
            ct.extend(struct.pack("<I", (s[2] ^ mw) & MASK32))
            off += 4
        if off < len(plaintext):
            rem = plaintext[off:]
            s[1] ^= 0x50
            state_update(s, self.key_words, 1280)
            mv = int.from_bytes(rem, "little")
            s[3] ^= mv
            cv = (s[2] ^ mv) & ((1 << (8 * len(rem))) - 1)
            ct.extend(cv.to_bytes(len(rem), "little"))
            s[1] ^= len(rem)
        s[1] ^= 0x70
        state_update(s, self.key_words, 1280)
        t0 = s[2]
        s[1] ^= 0x70
        state_update(s, self.key_words, 640)
        t1 = s[2]
        return bytes(ct), struct.pack("<2I", t0 & MASK32, t1 & MASK32)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        s = self._init_state(aad)
        pt = bytearray()
        off = 0
        while off + 4 <= len(ciphertext):
            s[1] ^= 0x50
            state_update(s, self.key_words, 1280)
            cw = struct.unpack_from("<I", ciphertext, off)[0]
            mw = (s[2] ^ cw) & MASK32
            s[3] ^= mw
            pt.extend(struct.pack("<I", mw))
            off += 4
        if off < len(ciphertext):
            rem = ciphertext[off:]
            s[1] ^= 0x50
            state_update(s, self.key_words, 1280)
            cv = int.from_bytes(rem, "little")
            mv = (s[2] ^ cv) & ((1 << (8 * len(rem))) - 1)
            s[3] ^= mv
            pt.extend(mv.to_bytes(len(rem), "little"))
            s[1] ^= len(rem)
        s[1] ^= 0x70
        state_update(s, self.key_words, 1280)
        t0 = s[2]
        s[1] ^= 0x70
        state_update(s, self.key_words, 640)
        t1 = s[2]
        exp_tag = struct.pack("<2I", t0 & MASK32, t1 & MASK32)
        if not hmac.compare_digest(exp_tag, tag):
            raise ValueError("TinyJAMBU-256 authentication tag mismatch")
        return bytes(pt)

    def encrypt_block(self, block: bytes) -> bytes:
        ct, tag = self.seal(block, b"")
        return ct + tag

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) < 8:
            raise ValueError("TinyJAMBU-256 ciphertext+tag must be at least 8 bytes")
        return self.open(block[:-8], block[-8:], b"")

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["TinyJambu256Cipher"]
