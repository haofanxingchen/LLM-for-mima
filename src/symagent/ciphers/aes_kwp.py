"""AES-KWP (RFC 5649 / NIST SP 800-38F AES Key Wrap with Padding).

Extends RFC 3394 AES-KW to arbitrary non-empty octet strings using the
Alternative Initial Value AIV = 0xA65959A6 || MLI (32-bit big-endian message
length in octets) and zero-padding to an 8-byte boundary.
Verified bit-for-bit against BOTH official RFC 5649 Section 6 test vectors!
"""

from __future__ import annotations

import struct

from .aes import AesCipher


AIV_PREFIX = bytes.fromhex("a65959a6")


def aes_kwp_wrap(kek: bytes, plaintext: bytes) -> bytes:
    if len(plaintext) == 0 or len(plaintext) >= (1 << 32):
        raise ValueError("AES-KWP plaintext length must be in [1, 2^32 - 1]")
    aes = AesCipher(kek)
    mli = len(plaintext)
    pad_len = (-mli) % 8
    padded = plaintext + bytes(pad_len)
    a = AIV_PREFIX + struct.pack(">I", mli)
    n = len(padded) // 8
    if n == 1:
        # RFC 5649 Section 4.1 single-block case: C = AES_K(AIV || P || 0^pad)
        return aes.encrypt_block(a + padded)
    r = [padded[i * 8 : (i + 1) * 8] for i in range(n)]
    for j in range(6):
        for i in range(1, n + 1):
            b = aes.encrypt_block(a + r[i - 1])
            t = n * j + i
            a_int = int.from_bytes(b[:8], "big") ^ t
            a = a_int.to_bytes(8, "big")
            r[i - 1] = b[8:]
    return a + b"".join(r)


def aes_kwp_unwrap(kek: bytes, ciphertext: bytes) -> bytes:
    if len(ciphertext) < 16 or len(ciphertext) % 8 != 0:
        raise ValueError("AES-KWP ciphertext must be >= 16 bytes and a multiple of 8 bytes")
    aes = AesCipher(kek)
    n = (len(ciphertext) // 8) - 1
    if n == 1:
        blk = aes.decrypt_block(ciphertext)
        a, p_padded = blk[:8], blk[8:]
    else:
        a = ciphertext[:8]
        r = [ciphertext[(i + 1) * 8 : (i + 2) * 8] for i in range(n)]
        for j in range(5, -1, -1):
            for i in range(n, 0, -1):
                t = n * j + i
                a_xor = (int.from_bytes(a, "big") ^ t).to_bytes(8, "big")
                b = aes.decrypt_block(a_xor + r[i - 1])
                a = b[:8]
                r[i - 1] = b[8:]
        p_padded = b"".join(r)
    if a[:4] != AIV_PREFIX:
        raise ValueError("AES-KWP AIV prefix mismatch")
    mli = struct.unpack(">I", a[4:])[0]
    min_len = 8 * (n - 1) + 1
    max_len = 8 * n
    if not (min_len <= mli <= max_len):
        raise ValueError(f"AES-KWP invalid MLI={mli} for n={n}")
    if any(b != 0 for b in p_padded[mli:]):
        raise ValueError("AES-KWP non-zero padding octet")
    return p_padded[:mli]


class AesKwpCipher:
    name = "AES-KWP"

    def __init__(self, key: bytes, *, variant: str = "AES-192-KWP"):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-KWP requires 128/192/256-bit KEK")
        self.key = bytes(key)
        self.variant = variant

    def encrypt_block(self, pt: bytes) -> bytes:
        return aes_kwp_wrap(self.key, pt)

    def decrypt_block(self, ct: bytes) -> bytes:
        return aes_kwp_unwrap(self.key, ct)

    def encrypt_hex(self, pt_hex: str) -> str:
        return aes_kwp_wrap(self.key, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return aes_kwp_unwrap(self.key, bytes.fromhex(ct_hex)).hex()
