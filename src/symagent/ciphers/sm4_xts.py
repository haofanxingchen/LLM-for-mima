"""SM4-XTS Disk/Storage Tweakable Encryption Mode (GB/T 17964 / IEEE P1619).

Dual-key SM4-128 (32-byte key K1 || K2) in XEX-based Tweaked-Codebook Mode
with Ciphertext Stealing over GF(2^128) / (x^128 + x^7 + x^2 + x + 1).
"""

from __future__ import annotations

from .aes_xts import _gf128_mul_alpha_le, _xor16
from .sm4 import Sm4Cipher


def sm4_xts_encrypt(key32: bytes, tweak16: bytes, plaintext: bytes) -> bytes:
    if len(key32) != 32:
        raise ValueError("SM4-XTS requires 32-byte dual key (K1 || K2)")
    if len(tweak16) != 16 or len(plaintext) < 16:
        raise ValueError("SM4-XTS requires 16-byte tweak and >= 16-byte data unit")
    c1 = Sm4Cipher(key32[:16])
    c2 = Sm4Cipher(key32[16:])
    t = c2.encrypt_block(tweak16)
    m = len(plaintext) // 16
    rem = len(plaintext) % 16
    full_blocks = m if rem == 0 else m - 1
    out = bytearray()
    for i in range(full_blocks):
        p = plaintext[16 * i : 16 * (i + 1)]
        out.extend(_xor16(c1.encrypt_block(_xor16(p, t)), t))
        t = _gf128_mul_alpha_le(t)
    if rem > 0:
        p_prev = plaintext[16 * (m - 1) : 16 * m]
        p_last = plaintext[16 * m :]
        cc = _xor16(c1.encrypt_block(_xor16(p_prev, t)), t)
        t_next = _gf128_mul_alpha_le(t)
        pp = p_last + cc[rem:]
        c_prev = _xor16(c1.encrypt_block(_xor16(pp, t_next)), t_next)
        out.extend(c_prev)
        out.extend(cc[:rem])
    return bytes(out)


def sm4_xts_decrypt(key32: bytes, tweak16: bytes, ciphertext: bytes) -> bytes:
    if len(key32) != 32:
        raise ValueError("SM4-XTS requires 32-byte dual key (K1 || K2)")
    if len(tweak16) != 16 or len(ciphertext) < 16:
        raise ValueError("SM4-XTS requires 16-byte tweak and >= 16-byte data unit")
    c1 = Sm4Cipher(key32[:16])
    c2 = Sm4Cipher(key32[16:])
    t = c2.encrypt_block(tweak16)
    m = len(ciphertext) // 16
    rem = len(ciphertext) % 16
    full_blocks = m if rem == 0 else m - 1
    out = bytearray()
    for i in range(full_blocks):
        c = ciphertext[16 * i : 16 * (i + 1)]
        out.extend(_xor16(c1.decrypt_block(_xor16(c, t)), t))
        t = _gf128_mul_alpha_le(t)
    if rem > 0:
        c_prev = ciphertext[16 * (m - 1) : 16 * m]
        c_last = ciphertext[16 * m :]
        t_next = _gf128_mul_alpha_le(t)
        pp = _xor16(c1.decrypt_block(_xor16(c_prev, t_next)), t_next)
        cc = c_last + pp[rem:]
        p_prev = _xor16(c1.decrypt_block(_xor16(cc, t)), t)
        out.extend(p_prev)
        out.extend(pp[:rem])
    return bytes(out)


class Sm4XtsCipher:
    name = "SM4-XTS"

    def __init__(self, key: bytes, *, variant: str = "SM4-128-XTS", tweak: bytes | None = None):
        if len(key) != 32:
            raise ValueError("SM4-XTS requires 32-byte dual key")
        self.key = bytes(key)
        self.variant = variant
        self.tweak = bytes(tweak) if tweak is not None else bytes(16)

    def encrypt_block(self, pt: bytes) -> bytes:
        return sm4_xts_encrypt(self.key, self.tweak, pt)

    def decrypt_block(self, ct: bytes) -> bytes:
        return sm4_xts_decrypt(self.key, self.tweak, ct)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
