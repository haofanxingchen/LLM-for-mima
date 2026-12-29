"""RFC 5297-Style Deterministic & Nonce-Misuse-Resistant SM4-SIV AEAD.

Combines S2V (CMAC-based PRF using GB/T 15852.1 SM4-CMAC) with SM4-CTR encryption
using a 32-byte key (K1 || K2) for full nonce-misuse-resistant authenticated encryption.
"""
from __future__ import annotations

from typing import Optional, Sequence, Tuple

from .aes_cmac import _dbl128
from .aes_siv import _xor_end
from .sm4 import Sm4Cipher
from .sm4_cmac import sm4_cmac


def sm4_s2v(k1: bytes, strings: Sequence[bytes]) -> bytes:
    if not strings:
        return sm4_cmac(k1, bytes(15) + bytes([0x01]))
    d = sm4_cmac(k1, bytes(16))
    for s in strings[:-1]:
        d = bytes(a ^ b for a, b in zip(_dbl128(d), sm4_cmac(k1, s)))
    sn = strings[-1]
    if len(sn) >= 16:
        t = _xor_end(sn, d)
    else:
        padded = sn + bytes([0x80]) + bytes(15 - len(sn))
        t = bytes(a ^ b for a, b in zip(_dbl128(d), padded))
    return sm4_cmac(k1, t)


def _sm4_siv_ctr(k2: bytes, v: bytes, data: bytes) -> bytes:
    q = bytearray(v)
    q[8] &= 0x7F
    q[12] &= 0x7F
    sm4 = Sm4Cipher(k2)
    ctr = int.from_bytes(bytes(q), "big")
    mask = (1 << 128) - 1
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = sm4.encrypt_block(ctr.to_bytes(16, "big"))
        out.extend(a ^ b for a, b in zip(data[off : off + 16], ks))
        ctr = (ctr + 1) & mask
    return bytes(out)


def sm4_siv_encrypt(key: bytes, plaintext: bytes, ad_list: Sequence[bytes] = ()) -> Tuple[bytes, bytes]:
    if len(key) != 32:
        raise ValueError("SM4-SIV requires a 32-byte key (K1 || K2)")
    k1, k2 = key[:16], key[16:]
    v = sm4_s2v(k1, list(ad_list) + [plaintext])
    ct = _sm4_siv_ctr(k2, v, plaintext)
    return v, ct


def sm4_siv_decrypt(key: bytes, v: bytes, ciphertext: bytes, ad_list: Sequence[bytes] = ()) -> bytes:
    if len(key) != 32:
        raise ValueError("SM4-SIV requires a 32-byte key (K1 || K2)")
    k1, k2 = key[:16], key[16:]
    pt = _sm4_siv_ctr(k2, v, ciphertext)
    if sm4_s2v(k1, list(ad_list) + [pt]) != v:
        raise ValueError("SM4-SIV authentication failed")
    return pt


class Sm4SivCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        if len(key) != 32:
            raise ValueError("SM4-SIV requires a 32-byte key")
        self.key = bytes(key)
        self.nonce = nonce
        self.variant = variant or "SM4-SIV-256"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        ads = [x for x in (aad, self.nonce) if x]
        v, ct = sm4_siv_encrypt(self.key, plaintext, ads)
        return ct, v

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        ads = [x for x in (aad, self.nonce) if x]
        return sm4_siv_decrypt(self.key, tag, ciphertext, ads)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (tag + ct).hex()

    def decrypt_hex(self, tag_ct_hex: str) -> str:
        raw = bytes.fromhex(tag_ct_hex)
        return self.open(raw[16:], raw[:16]).hex()
