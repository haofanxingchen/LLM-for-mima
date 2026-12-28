"""SNOW-V-GCM 5G/6G 256-bit Authenticated Encryption Mode (Ekdahl, Johansson, Maximov & Yang, ToSC 2019).

Follows Section 4 of Ekdahl et al. (IACR ToSC 2019(3)):
- Initializes SNOW-V with the official AEAD domain-separation constant array
  B[0..7] = [0x6C41, 0x7865, 0x6B45, 0x2064, 0x694A, 0x676E, 0x6854, 0x6D6F]
- Extracts keystream block z_0 as the 128-bit GHASH key H, and z_1 as the
  128-bit final tag whitening mask (EndPad)
- Encrypts plaintext with subsequent keystream blocks z_2, z_3, ...
- Computes 128-bit tag = GHASH_H(AD || pad || CT || pad || len(AD)*8 || len(CT)*8) ^ EndPad.
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from .aes_gcm import ghash as _ghash
from .snow_v import SnowVCipher, _xor128

_SNOW_V_AEAD_B_INIT = (0x6C41, 0x7865, 0x6B45, 0x2064, 0x694A, 0x676E, 0x6854, 0x6D6F)


class _SnowVAeadCore(SnowVCipher):
    """SNOW-V initialized in ToSC 2019 AEAD mode (non-zero B[0..7] domain constants)."""

    def _reset(self) -> None:
        k_words = struct.unpack("<16H", self._key)
        iv_words = struct.unpack("<8H", self._nonce)
        self.A = list(iv_words) + list(k_words[:8])
        self.B = list(_SNOW_V_AEAD_B_INIT) + list(k_words[8:])
        self.R1 = bytes(16)
        self.R2 = bytes(16)
        self.R3 = bytes(16)

        k_low = self._key[:16]
        k_high = self._key[16:]
        for r in range(16):
            z = self._keystream_block_raw()
            self._fsm_update()
            self._lfsr_update()
            z_words = struct.unpack("<8H", z)
            for i in range(8):
                self.A[8 + i] ^= z_words[i]
            if r == 14:
                self.R1 = _xor128(self.R1, k_low)
            elif r == 15:
                self.R1 = _xor128(self.R1, k_high)


def snow_v_gcm_seal(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> Tuple[bytes, bytes]:
    core = _SnowVAeadCore(key, nonce)
    h_bytes = core._next_block()
    end_pad = core._next_block()
    ks = bytearray()
    while len(ks) < len(plaintext):
        ks.extend(core._next_block())
    ct = bytes(a ^ b for a, b in zip(plaintext, ks[: len(plaintext)]))
    h_int = int.from_bytes(h_bytes, "big")
    s_int = _ghash(h_int, aad, ct)
    tag = _xor128(s_int.to_bytes(16, "big"), end_pad)
    return ct, tag


def snow_v_gcm_open(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> bytes:
    core = _SnowVAeadCore(key, nonce)
    h_bytes = core._next_block()
    end_pad = core._next_block()
    h_int = int.from_bytes(h_bytes, "big")
    s_int = _ghash(h_int, aad, ciphertext)
    expected = _xor128(s_int.to_bytes(16, "big"), end_pad)
    if expected != tag:
        raise ValueError("SNOW-V-GCM authentication tag mismatch")
    ks = bytearray()
    while len(ks) < len(ciphertext):
        ks.extend(core._next_block())
    return bytes(a ^ b for a, b in zip(ciphertext, ks[: len(ciphertext)]))


class SnowVGcmCipher:
    """SymAgent AEAD adapter for SNOW-V-GCM (32B key, 16B IV, 16B tag)."""

    name = "SNOW-V-GCM"
    key_bytes = 32
    nonce_bytes = 16
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("SNOW-V-GCM requires a 32-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if len(nonce) == 16 else (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "SNOW-V-GCM"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return snow_v_gcm_seal(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return snow_v_gcm_open(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
