"""Deoxys-II-128-128 AEAD reference implementation (CAESAR Defense-in-Depth Winner).

Follows Jean, Nikolić, Peyrin & Seurin (JoC 2021 / CAESAR Final Portfolio):
- Built on Deoxys-BC-256 (14-round AES-based TWEAKEY tweakable block cipher)
- Two-pass SIV-style nonce-misuse resistant AEAD (128-bit key, 120-bit nonce, 128-bit tag).
"""
from __future__ import annotations

from typing import Optional, Tuple

from .deoxys_bc import DeoxysBcCipher


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _tweak_prefix(prefix: int, counter: int) -> bytes:
    # 4-bit prefix in MSB of byte 0, 124-bit big-endian counter in remaining bits
    val = ((prefix & 0xF) << 124) | (counter & ((1 << 124) - 1))
    return val.to_bytes(16, "big")


def _pad16(blk: bytes) -> bytes:
    return blk + b"\x80" + bytes(15 - len(blk))


class DeoxysIICipher:
    """Deoxys-II-128-128 CAESAR Defense-in-Depth Winner AEAD (16B key, 15B nonce, 16B tag)."""

    key_bytes = 16
    nonce_bytes = 15
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(15), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Deoxys-II-128-128 requires a 16-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 15 else (nonce + bytes(15))[:15]
        self.variant = variant or "Deoxys-II-128-128"

    def _bc(self, tweak: bytes, block: bytes) -> bytes:
        return DeoxysBcCipher(self.key, tweak=tweak, variant="Deoxys-BC-256").encrypt_block(block)

    def _compute_tag(self, ad: bytes, plaintext: bytes) -> bytes:
        auth = bytes(16)
        # Associated data pass (prefix 0x2 full, 0x6 partial)
        full_ad = len(ad) // 16
        for i in range(full_ad):
            blk = ad[16 * i : 16 * (i + 1)]
            auth = _xor16(auth, self._bc(_tweak_prefix(0x2, i), blk))
        rem_ad = ad[16 * full_ad :]
        if rem_ad:
            auth = _xor16(auth, self._bc(_tweak_prefix(0x6, full_ad), _pad16(rem_ad)))

        # Message authentication pass (prefix 0x0 full, 0x4 partial)
        tag = auth
        full_m = len(plaintext) // 16
        for i in range(full_m):
            blk = plaintext[16 * i : 16 * (i + 1)]
            tag = _xor16(tag, self._bc(_tweak_prefix(0x0, i), blk))
        rem_m = plaintext[16 * full_m :]
        if rem_m:
            tag = _xor16(tag, self._bc(_tweak_prefix(0x4, full_m), _pad16(rem_m)))

        # Finalize tag with Nonce (prefix 0x1 || 15-byte Nonce)
        final_tweak = bytes([0x10 | (self.nonce[0] >> 4)]) + bytes(
            ((self.nonce[i] << 4) | (self.nonce[i + 1] >> 4)) & 0xFF for i in range(14)
        ) + bytes([(self.nonce[14] << 4) & 0xFF])
        # Official Deoxys-II v1.43: T = 0001 || 0^4 || N (120 bits) -> byte 0 = 0x10, bytes 1..15 = N
        final_tweak = b"\x10" + self.nonce
        return self._bc(final_tweak, tag)

    def _ctr_xor(self, tag: bytes, data: bytes) -> bytes:
        # Encryption pass: T_i = (tag with MSB set) XOR (0^64 || i)
        t_base = bytearray(tag)
        t_base[0] |= 0x80
        nonce_block = b"\x00" + self.nonce
        out = bytearray()
        for idx, off in enumerate(range(0, len(data), 16)):
            blk = data[off : off + 16]
            tw = bytearray(t_base)
            ctr_bytes = idx.to_bytes(8, "big")
            for j in range(8):
                tw[8 + j] ^= ctr_bytes[j]
            ks = self._bc(bytes(tw), nonce_block)
            out.extend(a ^ b for a, b in zip(blk, ks[: len(blk)]))
        return bytes(out)

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        tag = self._compute_tag(ad, plaintext)
        ct = self._ctr_xor(tag, plaintext)
        return ct, tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        pt = self._ctr_xor(tag, ciphertext)
        if self._compute_tag(ad, pt) != tag:
            raise ValueError("Deoxys-II-128-128 authentication tag mismatch")
        return pt

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("Deoxys-II ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()
