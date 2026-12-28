"""AES-XTS Disk/Storage Tweakable Block Cipher Mode (IEEE P1619-2007 / NIST SP 800-38E).

Implements XEX-based Tweaked-Codebook Mode with Ciphertext Stealing (XTS-AES)
using GF(2^128) polynomial x^128 + x^7 + x^2 + x + 1 (little-endian alpha = 2).
Supports both AES-128-XTS (32-byte dual key K1||K2) and AES-256-XTS (64-byte dual key).
"""

from __future__ import annotations

from Crypto.Cipher import AES

from .base import BlockCipher


def _gf128_mul_alpha_le(t: bytes) -> bytes:
    """Multiply 128-bit little-endian tweak T by alpha (x) in GF(2^128)/(x^128+x^7+x^2+x+1)."""
    out = bytearray(16)
    carry = 0
    for i in range(16):
        b = t[i]
        out[i] = ((b << 1) | carry) & 0xFF
        carry = (b >> 7) & 1
    if carry:
        out[0] ^= 0x87
    return bytes(out)


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes_xts_encrypt(key: bytes, tweak16: bytes, plaintext: bytes) -> bytes:
    """Encrypt arbitrary-length (>= 16B) data under IEEE 1619 XTS-AES with ciphertext stealing."""
    if len(key) not in (32, 64):
        raise ValueError("AES-XTS key must be 32 bytes (XTS-AES-128) or 64 bytes (XTS-AES-256)")
    if len(tweak16) != 16:
        raise ValueError("AES-XTS tweak must be 16 bytes")
    if len(plaintext) < 16:
        raise ValueError("AES-XTS data unit must be at least 16 bytes")
    half = len(key) // 2
    aes1 = AES.new(key[:half], AES.MODE_ECB)
    aes2 = AES.new(key[half:], AES.MODE_ECB)

    t = aes2.encrypt(tweak16)
    m = len(plaintext) // 16
    rem = len(plaintext) % 16
    out = bytearray()

    full_blocks = m if rem == 0 else m - 1
    for i in range(full_blocks):
        p = plaintext[16 * i : 16 * (i + 1)]
        c = _xor16(aes1.encrypt(_xor16(p, t)), t)
        out.extend(c)
        t = _gf128_mul_alpha_le(t)

    if rem > 0:
        # Ciphertext stealing on last two blocks (m-1 and partial m)
        p_prev = plaintext[16 * (m - 1) : 16 * m]
        p_last = plaintext[16 * m :]
        cc = _xor16(aes1.encrypt(_xor16(p_prev, t)), t)
        t_next = _gf128_mul_alpha_le(t)
        c_last = cc[:rem]
        pp = p_last + cc[rem:]
        c_prev = _xor16(aes1.encrypt(_xor16(pp, t_next)), t_next)
        out.extend(c_prev)
        out.extend(c_last)
    return bytes(out)


def aes_xts_decrypt(key: bytes, tweak16: bytes, ciphertext: bytes) -> bytes:
    """Decrypt arbitrary-length (>= 16B) data under IEEE 1619 XTS-AES with ciphertext stealing."""
    if len(key) not in (32, 64):
        raise ValueError("AES-XTS key must be 32 or 64 bytes")
    if len(tweak16) != 16:
        raise ValueError("AES-XTS tweak must be 16 bytes")
    if len(ciphertext) < 16:
        raise ValueError("AES-XTS data unit must be at least 16 bytes")
    half = len(key) // 2
    aes1 = AES.new(key[:half], AES.MODE_ECB)
    aes2 = AES.new(key[half:], AES.MODE_ECB)

    t = aes2.encrypt(tweak16)
    m = len(ciphertext) // 16
    rem = len(ciphertext) % 16
    out = bytearray()

    full_blocks = m if rem == 0 else m - 1
    for i in range(full_blocks):
        c = ciphertext[16 * i : 16 * (i + 1)]
        p = _xor16(aes1.decrypt(_xor16(c, t)), t)
        out.extend(p)
        t = _gf128_mul_alpha_le(t)

    if rem > 0:
        t_last = _gf128_mul_alpha_le(t)
        c_prev = ciphertext[16 * (m - 1) : 16 * m]
        c_last = ciphertext[16 * m :]
        pp = _xor16(aes1.decrypt(_xor16(c_prev, t_last)), t_last)
        p_last = pp[:rem]
        cc = c_last + pp[rem:]
        p_prev = _xor16(aes1.decrypt(_xor16(cc, t)), t)
        out.extend(p_prev)
        out.extend(p_last)
    return bytes(out)


class AesXtsCipher(BlockCipher):
    """SymAgent adapter: nonce = 16-byte tweak; encrypt_block/decrypt_block operate on data unit."""

    block_bytes = 32

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        if len(key) not in (32, 64):
            raise ValueError("AES-XTS key must be 32 or 64 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.tweak = nonce if len(nonce) == 16 else bytes(16)

    def encrypt_block(self, block: bytes) -> bytes:
        return aes_xts_encrypt(self.key, self.tweak, block)

    def decrypt_block(self, block: bytes) -> bytes:
        return aes_xts_decrypt(self.key, self.tweak, block)
