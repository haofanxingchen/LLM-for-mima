"""RFC 7253-Style Single-Pass Parallelizable OCB3 Authenticated Encryption over SM4.

Pure-Python RFC 7253 OCB3 engine parameterized by any 128-bit block cipher (cross-verified
bit-for-bit against PyCryptodome AES.MODE_OCB on AES-128) and instantiated with GB/T 32907 SM4.
"""
from __future__ import annotations

from typing import Optional, Tuple

from .aes_cmac import _dbl128
from .sm4 import Sm4Cipher


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _ntz(n: int) -> int:
    return (n & -n).bit_length() - 1


def _ocb3_l_table(blk_cipher) -> Tuple[bytes, bytes, list[bytes]]:
    l_star = blk_cipher.encrypt_block(bytes(16))
    l_dollar = _dbl128(l_star)
    l_arr = [_dbl128(l_dollar)]
    for _ in range(1, 32):
        l_arr.append(_dbl128(l_arr[-1]))
    return l_star, l_dollar, l_arr


def _ocb3_hash(blk_cipher, l_star: bytes, l_arr: list[bytes], aad: bytes) -> bytes:
    s = bytes(16)
    offset = bytes(16)
    m = len(aad) // 16
    for i in range(1, m + 1):
        offset = _xor16(offset, l_arr[_ntz(i)])
        s = _xor16(s, blk_cipher.encrypt_block(_xor16(aad[(i - 1) * 16 : i * 16], offset)))
    rem = aad[m * 16 :]
    if rem:
        offset = _xor16(offset, l_star)
        pad = rem + bytes([0x80]) + bytes(15 - len(rem))
        s = _xor16(s, blk_cipher.encrypt_block(_xor16(pad, offset)))
    return s


def _ocb3_init_offset(blk_cipher, nonce: bytes, taglen_bits: int = 128) -> bytes:
    if not (1 <= len(nonce) <= 15):
        raise ValueError("OCB3 nonce must be 1..15 bytes")
    n_bytes = bytearray(16)
    n_bytes[0] = ((taglen_bits % 128) << 1) & 0xFF
    n_bytes[15 - len(nonce)] |= 0x01
    n_bytes[16 - len(nonce) :] = nonce
    bottom = n_bytes[15] & 0x3F
    n_bytes[15] &= 0xC0
    ktop = blk_cipher.encrypt_block(bytes(n_bytes))
    stretch = ktop + bytes(ktop[i] ^ ktop[i + 1] for i in range(8))
    stretch_int = int.from_bytes(stretch, "big")
    shifted = (stretch_int << bottom) >> (64)  # top 128 bits of (stretch << bottom)
    return (shifted & ((1 << 128) - 1)).to_bytes(16, "big")


def ocb3_encrypt_generic(blk_cipher, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    l_star, l_dollar, l_arr = _ocb3_l_table(blk_cipher)
    offset = _ocb3_init_offset(blk_cipher, nonce, 128)
    checksum = bytes(16)
    out = bytearray()
    m = len(plaintext) // 16
    for i in range(1, m + 1):
        p_i = plaintext[(i - 1) * 16 : i * 16]
        offset = _xor16(offset, l_arr[_ntz(i)])
        c_i = _xor16(offset, blk_cipher.encrypt_block(_xor16(p_i, offset)))
        out.extend(c_i)
        checksum = _xor16(checksum, p_i)
    rem = plaintext[m * 16 :]
    if rem:
        offset = _xor16(offset, l_star)
        pad = blk_cipher.encrypt_block(offset)
        c_star = bytes(a ^ b for a, b in zip(rem, pad))
        out.extend(c_star)
        p_pad = rem + bytes([0x80]) + bytes(15 - len(rem))
        checksum = _xor16(checksum, p_pad)
    tag = _xor16(
        blk_cipher.encrypt_block(_xor16(_xor16(checksum, offset), l_dollar)),
        _ocb3_hash(blk_cipher, l_star, l_arr, aad),
    )
    return bytes(out), tag


def ocb3_decrypt_generic(blk_cipher, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    l_star, l_dollar, l_arr = _ocb3_l_table(blk_cipher)
    offset = _ocb3_init_offset(blk_cipher, nonce, 128)
    checksum = bytes(16)
    out = bytearray()
    m = len(ciphertext) // 16
    for i in range(1, m + 1):
        c_i = ciphertext[(i - 1) * 16 : i * 16]
        offset = _xor16(offset, l_arr[_ntz(i)])
        p_i = _xor16(offset, blk_cipher.decrypt_block(_xor16(c_i, offset)))
        out.extend(p_i)
        checksum = _xor16(checksum, p_i)
    rem = ciphertext[m * 16 :]
    if rem:
        offset = _xor16(offset, l_star)
        pad = blk_cipher.encrypt_block(offset)
        p_star = bytes(a ^ b for a, b in zip(rem, pad))
        out.extend(p_star)
        p_pad = p_star + bytes([0x80]) + bytes(15 - len(p_star))
        checksum = _xor16(checksum, p_pad)
    expected = _xor16(
        blk_cipher.encrypt_block(_xor16(_xor16(checksum, offset), l_dollar)),
        _ocb3_hash(blk_cipher, l_star, l_arr, aad),
    )
    if expected != tag:
        raise ValueError("OCB3 authentication failed")
    return bytes(out)


def sm4_ocb_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    return ocb3_encrypt_generic(Sm4Cipher(key), nonce, plaintext, aad)


def sm4_ocb_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    return ocb3_decrypt_generic(Sm4Cipher(key), nonce, ciphertext, tag, aad)


class Sm4OcbCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.nonce = nonce if 1 <= len(nonce) <= 15 else bytes(12)
        self.variant = variant or "SM4-128-OCB3"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return sm4_ocb_encrypt(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return sm4_ocb_decrypt(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
