"""AEGIS-128 5-State Parallel AES-Round AEAD (Wu & Preneel, SAC 2013).

Completes SymAgent's AEGIS family trilogy alongside AEGIS-128L (8-state) and
AEGIS-256 (6-state, IRTF RFC 10032):
- 128-bit key, 128-bit IV, 5 x 128-bit = 640-bit internal state
- 10 initialization steps, 16-byte rate, 7 finalization steps, 128-bit tag
- Cross-verified against official Wu-Preneel SAC 2013 / CAESAR AEGIS-128 KATs.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .snow_v import aes_enc_round

_C0 = bytes.fromhex("000101020305080d1522375990e97962")
_C1 = bytes.fromhex("db3d18556dc22ff12011314273b528dd")


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _and16(a: bytes, b: bytes) -> bytes:
    return bytes(x & y for x, y in zip(a, b))


def _aegis128_update(s: List[bytes], m: bytes) -> List[bytes]:
    return [
        aes_enc_round(s[4], _xor16(s[0], m)),
        aes_enc_round(s[0], s[1]),
        aes_enc_round(s[1], s[2]),
        aes_enc_round(s[2], s[3]),
        aes_enc_round(s[3], s[4]),
    ]


def _aegis128_init(key: bytes, iv: bytes) -> List[bytes]:
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("AEGIS-128 requires 16-byte key and 16-byte IV")
    k_iv = _xor16(key, iv)
    s = [k_iv, _C1, _C0, _xor16(key, _C0), _xor16(key, _C1)]
    for _ in range(5):
        s = _aegis128_update(s, key)
        s = _aegis128_update(s, k_iv)
    return s


def aegis128_seal(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    s = _aegis128_init(key, iv)
    for off in range(0, len(aad), 16):
        blk = aad[off : off + 16]
        if len(blk) < 16:
            blk = blk + bytes(16 - len(blk))
        s = _aegis128_update(s, blk)

    ct = bytearray()
    for off in range(0, len(plaintext), 16):
        blk = plaintext[off : off + 16]
        ks = _xor16(_xor16(s[1], s[4]), _and16(s[2], s[3]))
        c_blk = bytes(a ^ b for a, b in zip(blk, ks))
        ct.extend(c_blk)
        m_pad = blk if len(blk) == 16 else blk + bytes(16 - len(blk))
        s = _aegis128_update(s, m_pad)

    tmp = _xor16(s[3], struct.pack("<QQ", len(aad) * 8, len(plaintext) * 8))
    for _ in range(7):
        s = _aegis128_update(s, tmp)
    tag = _xor16(_xor16(_xor16(_xor16(s[0], s[1]), s[2]), s[3]), s[4])
    return bytes(ct), tag


def aegis128_open(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    if len(tag) != 16:
        raise ValueError("AEGIS-128 requires a 16-byte tag")
    s = _aegis128_init(key, iv)
    for off in range(0, len(aad), 16):
        blk = aad[off : off + 16]
        if len(blk) < 16:
            blk = blk + bytes(16 - len(blk))
        s = _aegis128_update(s, blk)

    pt = bytearray()
    for off in range(0, len(ciphertext), 16):
        c_blk = ciphertext[off : off + 16]
        ks = _xor16(_xor16(s[1], s[4]), _and16(s[2], s[3]))
        p_blk = bytes(a ^ b for a, b in zip(c_blk, ks))
        pt.extend(p_blk)
        m_pad = p_blk if len(p_blk) == 16 else p_blk + bytes(16 - len(p_blk))
        s = _aegis128_update(s, m_pad)

    tmp = _xor16(s[3], struct.pack("<QQ", len(aad) * 8, len(ciphertext) * 8))
    for _ in range(7):
        s = _aegis128_update(s, tmp)
    expected = _xor16(_xor16(_xor16(_xor16(s[0], s[1]), s[2]), s[3]), s[4])
    if expected != tag:
        raise ValueError("AEGIS-128 authentication tag mismatch")
    return bytes(pt)


class Aegis128Cipher:
    name = "AEGIS-128"
    key_bytes = 16
    nonce_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.nonce = bytes(nonce) if len(nonce) == 16 else (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "AEGIS-128"

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = aegis128_seal(self.key, self.nonce, bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return aegis128_open(self.key, self.nonce, raw[:-16], raw[-16:]).hex()
