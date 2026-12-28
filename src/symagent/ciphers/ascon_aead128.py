"""NIST SP 800-232 (2025) Finalized Ascon-AEAD128 (Little-Endian Standard).

Implements the finalized NIST SP 800-232 Ascon-AEAD128 specification (distinct
from the earlier big-endian CAESAR/NIST LWC Round 3 v1.2 draft):
- 128-bit key, 128-bit nonce, 128-bit rate (r = 16 bytes), 128-bit tag
- Official little-endian 64-bit IV: 0x00001000808C0001
- Rounds a=12 (init & final), b=8 (associated data & encryption)
- Little-endian lane packing, 0x01 padding byte, and domain separation bit st[4] ^= (1 << 63).
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .ascon import _permutation

ASCON_AEAD128_SP800_232_IV = 0x00001000808C0001


def _pad_le16(data: bytes) -> bytes:
    """SP 800-232 pad(X, 128): append 0x01 then 0x00 bytes to 16-byte multiple."""
    out = bytearray(data)
    out.append(0x01)
    while len(out) % 16 != 0:
        out.append(0x00)
    return bytes(out)


def ascon_aead128_sp800_232_seal(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> Tuple[bytes, bytes]:
    """NIST SP 800-232 Ascon-AEAD128 authenticated encryption -> (ct, tag)."""
    if len(key) != 16:
        raise ValueError("Ascon-AEAD128 requires a 16-byte key")
    if len(nonce) != 16:
        raise ValueError("Ascon-AEAD128 requires a 16-byte nonce")
    k0, k1 = struct.unpack("<2Q", key)
    n0, n1 = struct.unpack("<2Q", nonce)

    st: List[int] = [ASCON_AEAD128_SP800_232_IV, k0, k1, n0, n1]
    _permutation(st, 12)
    st[3] ^= k0
    st[4] ^= k1

    # Associated data (only if non-empty)
    if aad:
        padded_ad = _pad_le16(aad)
        for off in range(0, len(padded_ad), 16):
            a0, a1 = struct.unpack_from("<2Q", padded_ad, off)
            st[0] ^= a0
            st[1] ^= a1
            _permutation(st, 8)
    # Domain separation (MSB of lane 4 in SP 800-232 little-endian layout)
    st[4] ^= 1 << 63

    # Plaintext encryption
    ct = bytearray()
    full_blocks = len(plaintext) // 16
    for i in range(full_blocks):
        p0, p1 = struct.unpack_from("<2Q", plaintext, 16 * i)
        st[0] ^= p0
        st[1] ^= p1
        ct.extend(struct.pack("<2Q", st[0], st[1]))
        _permutation(st, 8)

    rem = plaintext[16 * full_blocks :]
    if rem:
        s_bytes = bytearray(struct.pack("<2Q", st[0], st[1]))
        for j, b in enumerate(rem):
            s_bytes[j] ^= b
            ct.append(s_bytes[j])
        s_bytes[len(rem)] ^= 0x01
        st[0], st[1] = struct.unpack("<2Q", bytes(s_bytes))
    else:
        st[0] ^= 0x01

    # Finalization
    st[2] ^= k0
    st[3] ^= k1
    _permutation(st, 12)
    tag = struct.pack("<2Q", st[3] ^ k0, st[4] ^ k1)
    return bytes(ct), tag


def ascon_aead128_sp800_232_open(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> bytes:
    """NIST SP 800-232 Ascon-AEAD128 authenticated decryption."""
    if len(key) != 16 or len(nonce) != 16 or len(tag) != 16:
        raise ValueError("Ascon-AEAD128 requires 16-byte key, nonce, and tag")
    k0, k1 = struct.unpack("<2Q", key)
    n0, n1 = struct.unpack("<2Q", nonce)

    st: List[int] = [ASCON_AEAD128_SP800_232_IV, k0, k1, n0, n1]
    _permutation(st, 12)
    st[3] ^= k0
    st[4] ^= k1

    if aad:
        padded_ad = _pad_le16(aad)
        for off in range(0, len(padded_ad), 16):
            a0, a1 = struct.unpack_from("<2Q", padded_ad, off)
            st[0] ^= a0
            st[1] ^= a1
            _permutation(st, 8)
    st[4] ^= 1 << 63

    pt = bytearray()
    full_blocks = len(ciphertext) // 16
    for i in range(full_blocks):
        c0, c1 = struct.unpack_from("<2Q", ciphertext, 16 * i)
        pt.extend(struct.pack("<2Q", st[0] ^ c0, st[1] ^ c1))
        st[0], st[1] = c0, c1
        _permutation(st, 8)

    rem = ciphertext[16 * full_blocks :]
    if rem:
        s_bytes = bytearray(struct.pack("<2Q", st[0], st[1]))
        for j, cb in enumerate(rem):
            pt.append(s_bytes[j] ^ cb)
            s_bytes[j] = cb
        s_bytes[len(rem)] ^= 0x01
        st[0], st[1] = struct.unpack("<2Q", bytes(s_bytes))
    else:
        st[0] ^= 0x01

    st[2] ^= k0
    st[3] ^= k1
    _permutation(st, 12)
    expected = struct.pack("<2Q", st[3] ^ k0, st[4] ^ k1)
    if expected != tag:
        raise ValueError("NIST SP 800-232 Ascon-AEAD128 authentication tag mismatch")
    return bytes(pt)


class AsconAead128Sp800232Cipher:
    """SymAgent AEAD adapter for finalized NIST SP 800-232 Ascon-AEAD128."""

    name = "Ascon-AEAD128 (SP 800-232)"
    key_bytes = 16
    nonce_bytes = 16
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Ascon-AEAD128 requires a 16-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if len(nonce) == 16 else (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "Ascon-AEAD128-SP800-232"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return ascon_aead128_sp800_232_seal(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return ascon_aead128_sp800_232_open(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
