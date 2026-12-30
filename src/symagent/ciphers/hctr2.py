"""Reference implementation of HCTR2 (Crowley, Harkins & Biggers, ToSC 2022 / NIST Accordion Mode).

Length-preserving wide-block tweakable encryption mode combining AES-128,
POLYVAL universal hashing over GF(2^128), and XCTR counter encryption.
Encrypts arbitrary messages of length >= 16 bytes using a 128-bit key and
arbitrary-length tweak (passed via ``nonce``).
"""
from __future__ import annotations

import struct
from typing import Optional

from .aes import AesCipher
from .aes_gcm_siv import polyval


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _xctr(aes: AesCipher, seed: bytes, data: bytes) -> bytes:
    out = bytearray()
    ctr = 1
    for i in range(0, len(data), 16):
        blk = data[i : i + 16]
        ctr_blk = struct.pack("<QQ", ctr, 0)
        ks = aes.encrypt_block(_xor_bytes(seed, ctr_blk))
        out.extend(_xor_bytes(blk, ks[: len(blk)]))
        ctr += 1
    return bytes(out)


def _hctr2_hash(h_key: bytes, tweak: bytes, tail: bytes) -> bytes:
    """Exact HCTR2 POLYVAL domain-separated hash over (tweak, tail)."""
    t_bits = len(tweak) * 8
    divisible = (len(tail) % 16) == 0
    tweak_len_encode = 2 * t_bits + (2 if divisible else 3)
    hdr = struct.pack("<QQ", tweak_len_encode, 0)

    t_pad_len = (-len(tweak)) % 16
    t_padded = tweak + bytes(t_pad_len)

    if divisible:
        n_padded = tail
    else:
        rem = len(tail) % 16
        n_padded = tail + b"\x01" + bytes(16 - rem - 1)

    return polyval(h_key, hdr + t_padded + n_padded)


class Hctr2Cipher:
    """HCTR2-AES-128 wide-block tweakable enciphering mode (ToSC 2022 / NIST Accordion)."""

    key_sizes = (16, 32)
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) not in (16, 32):
            raise ValueError("HCTR2 requires a 16-byte (AES-128) or 32-byte (AES-256) key")
        self.key = bytes(key)
        self.tweak = bytes(nonce or b"")
        self.variant = variant or ("HCTR2-AES-128" if len(key) == 16 else "HCTR2-AES-256")
        self._aes = AesCipher(self.key)
        self._h = self._aes.encrypt_block(bytes(16))
        self._l = self._aes.encrypt_block(struct.pack("<QQ", 1, 0))

    def encrypt(self, plaintext: bytes, tweak: Optional[bytes] = None) -> bytes:
        if len(plaintext) < 16:
            raise ValueError("HCTR2 plaintext must be at least 16 bytes")
        tw = self.tweak if tweak is None else tweak
        m, n = plaintext[:16], plaintext[16:]
        mm = _xor_bytes(m, _hctr2_hash(self._h, tw, n))
        uu = self._aes.encrypt_block(mm)
        s = _xor_bytes(_xor_bytes(mm, uu), self._l)
        v = _xctr(self._aes, s, n)
        u = _xor_bytes(uu, _hctr2_hash(self._h, tw, v))
        return u + v

    def decrypt(self, ciphertext: bytes, tweak: Optional[bytes] = None) -> bytes:
        if len(ciphertext) < 16:
            raise ValueError("HCTR2 ciphertext must be at least 16 bytes")
        tw = self.tweak if tweak is None else tweak
        u, v = ciphertext[:16], ciphertext[16:]
        uu = _xor_bytes(u, _hctr2_hash(self._h, tw, v))
        mm = self._aes.decrypt_block(uu)
        s = _xor_bytes(_xor_bytes(mm, uu), self._l)
        n = _xctr(self._aes, s, v)
        m = _xor_bytes(mm, _hctr2_hash(self._h, tw, n))
        return m + n

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt(bytes.fromhex(ct_hex)).hex()


__all__ = ["Hctr2Cipher"]
