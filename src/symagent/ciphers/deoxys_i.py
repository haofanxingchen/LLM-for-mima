"""Deoxys-I-128-128 Single-Pass Tweakable Block Cipher AEAD (CAESAR Finalist / JoC 2021).

Follows Jean, Nikolić, Peyrin & Seurin (JoC 2021, ΘCB3 mode over Deoxys-BC-256):
- 128-bit key, 64-bit nonce (8 bytes), 128-bit authentication tag
- Single-pass parallelizable encryption and authentication using domain-separated
  128-bit tweaks (4-bit prefix || 64-bit nonce || 60-bit counter).
"""

from __future__ import annotations

from typing import Optional, Tuple

from .deoxys_bc import DeoxysBcCipher


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _pad16(blk: bytes) -> bytes:
    return blk + b"\x80" + bytes(15 - len(blk))


def _tweak_ad(prefix: int, counter: int) -> bytes:
    val = ((prefix & 0xF) << 124) | (counter & ((1 << 124) - 1))
    return val.to_bytes(16, "big")


def _tweak_msg(prefix: int, nonce8: bytes, counter: int) -> bytes:
    n_int = int.from_bytes(nonce8, "big")
    val = ((prefix & 0xF) << 124) | (n_int << 60) | (counter & ((1 << 60) - 1))
    return val.to_bytes(16, "big")


class DeoxysICipher:
    """Deoxys-I-128-128 nonce-respecting ΘCB3 AEAD (16B key, 8B nonce, 16B tag)."""

    name = "Deoxys-I-128-128"
    key_bytes = 16
    nonce_bytes = 8
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(8), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Deoxys-I-128-128 requires a 16-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if len(nonce) == 8 else (bytes(nonce) + bytes(8))[:8]
        self.variant = variant or "Deoxys-I-128-128"

    def _bc_enc(self, tweak: bytes, block: bytes) -> bytes:
        return DeoxysBcCipher(self.key, tweak=tweak, variant="Deoxys-BC-256").encrypt_block(block)

    def _bc_dec(self, tweak: bytes, block: bytes) -> bytes:
        return DeoxysBcCipher(self.key, tweak=tweak, variant="Deoxys-BC-256").decrypt_block(block)

    def _auth_ad(self, ad: bytes) -> bytes:
        auth = bytes(16)
        full_ad = len(ad) // 16
        for i in range(full_ad):
            auth = _xor16(auth, self._bc_enc(_tweak_ad(0x2, i), ad[16 * i : 16 * (i + 1)]))
        rem_ad = ad[16 * full_ad :]
        if rem_ad:
            auth = _xor16(auth, self._bc_enc(_tweak_ad(0x6, full_ad), _pad16(rem_ad)))
        return auth

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        auth = self._auth_ad(ad)
        checksum = bytes(16)
        ct = bytearray()
        full_m = len(plaintext) // 16
        for i in range(full_m):
            blk = plaintext[16 * i : 16 * (i + 1)]
            checksum = _xor16(checksum, blk)
            ct.extend(self._bc_enc(_tweak_msg(0x0, self.nonce, i), blk))
        rem_m = plaintext[16 * full_m :]
        if rem_m:
            pad_blk = _pad16(rem_m)
            checksum = _xor16(checksum, pad_blk)
            pad_ks = self._bc_enc(_tweak_msg(0x4, self.nonce, full_m), bytes(16))
            ct.extend(a ^ b for a, b in zip(rem_m, pad_ks[: len(rem_m)]))
            final_tag = _xor16(auth, self._bc_enc(_tweak_msg(0x5, self.nonce, full_m), checksum))
        else:
            final_tag = _xor16(auth, self._bc_enc(_tweak_msg(0x1, self.nonce, full_m), checksum))
        return bytes(ct), final_tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        auth = self._auth_ad(ad)
        checksum = bytes(16)
        pt = bytearray()
        full_c = len(ciphertext) // 16
        for i in range(full_c):
            blk = ciphertext[16 * i : 16 * (i + 1)]
            m_blk = self._bc_dec(_tweak_msg(0x0, self.nonce, i), blk)
            checksum = _xor16(checksum, m_blk)
            pt.extend(m_blk)
        rem_c = ciphertext[16 * full_c :]
        if rem_c:
            pad_ks = self._bc_enc(_tweak_msg(0x4, self.nonce, full_c), bytes(16))
            m_rem = bytes(a ^ b for a, b in zip(rem_c, pad_ks[: len(rem_c)]))
            checksum = _xor16(checksum, _pad16(m_rem))
            pt.extend(m_rem)
            expected = _xor16(auth, self._bc_enc(_tweak_msg(0x5, self.nonce, full_c), checksum))
        else:
            expected = _xor16(auth, self._bc_enc(_tweak_msg(0x1, self.nonce, full_c), checksum))
        if expected != tag:
            raise ValueError("Deoxys-I-128-128 authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
