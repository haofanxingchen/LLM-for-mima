"""Reference implementation of AES-SIV (IETF RFC 5297 — Synthetic IV MRAE).

Implements Rogaway-Shrimpton (EUROCRYPT 2006) / RFC 5297 deterministic &
nonce-misuse-resistant authenticated encryption combining S2V (CMAC-based PRF)
and AES-CTR, matching RFC 5297 Appendix A.1 & A.2 official vectors bit-for-bit.
"""

from __future__ import annotations

from typing import Optional, Sequence, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .aes_cmac import _dbl128, aes_cmac


def _xor_end(a: bytes, b: bytes) -> bytes:
    """RFC 5297 xorend(A, B): XOR B into the last len(B) bytes of A (len(A) >= len(B))."""
    prefix = a[: len(a) - len(b)]
    suffix = bytes(x ^ y for x, y in zip(a[len(a) - len(b) :], b))
    return prefix + suffix


def s2v(k1: bytes, strings: Sequence[bytes]) -> bytes:
    """RFC 5297 Section 2.4 S2V string-to-vector PRF using AES-CMAC."""
    if not strings:
        return aes_cmac(k1, bytes(15) + b"\x01")
    d = aes_cmac(k1, bytes(16))
    for s in strings[:-1]:
        d = bytes(a ^ b for a, b in zip(_dbl128(d), aes_cmac(k1, s)))
    sn = strings[-1]
    if len(sn) >= 16:
        t = _xor_end(sn, d)
    else:
        padded = sn + b"\x80" + bytes(15 - len(sn))
        t = bytes(a ^ b for a, b in zip(_dbl128(d), padded))
    return aes_cmac(k1, t)


def _aes_siv_ctr(k2: bytes, v: bytes, data: bytes) -> bytes:
    # RFC 5297 Section 2.6: clear 31st and 63rd bits (0-indexed from LSB of 128-bit IV)
    q = bytearray(v)
    q[8] &= 0x7F
    q[12] &= 0x7F
    enc = Cipher(algorithms.AES(k2), modes.CTR(bytes(q))).encryptor()
    return enc.update(data) + enc.finalize()


def aes_siv_encrypt(key: bytes, plaintext: bytes, ad_list: Sequence[bytes] = ()) -> Tuple[bytes, bytes]:
    """Encrypt with RFC 5297 AES-SIV; returns (synthetic_iv_tag, ciphertext)."""
    if len(key) not in (32, 48, 64):
        raise ValueError("AES-SIV key must be 32 (AES-SIV-256), 48, or 64 bytes")
    half = len(key) // 2
    k1, k2 = key[:half], key[half:]
    v = s2v(k1, list(ad_list) + [plaintext])
    ct = _aes_siv_ctr(k2, v, plaintext)
    return v, ct


def aes_siv_decrypt(key: bytes, v: bytes, ciphertext: bytes, ad_list: Sequence[bytes] = ()) -> bytes:
    """Decrypt and verify RFC 5297 AES-SIV."""
    if len(key) not in (32, 48, 64):
        raise ValueError("AES-SIV key must be 32, 48, or 64 bytes")
    half = len(key) // 2
    k1, k2 = key[:half], key[half:]
    pt = _aes_siv_ctr(k2, v, ciphertext)
    t = s2v(k1, list(ad_list) + [pt])
    if t != v:
        raise ValueError("AES-SIV authentication failed")
    return pt


class AesSivCipher:
    """RFC 5297 AES-SIV MRAE adapter for SymAgent (output = IV||CT)."""

    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) not in (32, 48, 64):
            raise ValueError("AES-SIV key must be 32, 48, or 64 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.nonce = nonce  # treated as single AD component when supplied
        self.variant = variant or f"AES-SIV-{len(key) * 4}"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        ads = []
        if aad:
            ads.append(aad)
        if self.nonce:
            ads.append(self.nonce)
        v, ct = aes_siv_encrypt(self.key, plaintext, ads)
        return ct, v

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        ads = []
        if aad:
            ads.append(aad)
        if self.nonce:
            ads.append(self.nonce)
        return aes_siv_decrypt(self.key, tag, ciphertext, ads)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (tag + ct).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return self.open(raw[16:], raw[:16]).hex()
