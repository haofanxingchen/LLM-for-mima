"""AES-OCB1 (Rogaway, Bellare, Black, Krovetz — ACM CCS 2001).

Original single-pass Offset Codebook authenticated encryption mode (OCB1),
completing SymAgent's full OCB trilogy (OCB1 CCS 2001 / broken OCB2 ISO 19772
CRYPTO 2019 / secure OCB3 RFC 7253):
  - Gray-code offset sequence Z[i] = R ^ gamma(i) * L over GF(2^128)
  - Separate final-block pad Y_m = E_K(len(M_m) ^ L_inv ^ Z[m])
  - Checksum = M_1 ^ ... ^ M_{m-1} ^ (C_m || 0*) ^ Y_m
  - Tag = E_K(Checksum ^ Z[m])[:tag_len] (immune to OCB2's 1-query forgery!).
"""

from __future__ import annotations

from typing import Tuple

from .aes import AesCipher
from .aes_cmac import _dbl128


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _inv2_128(blk: bytes) -> bytes:
    """Multiply by x^{-1} in GF(2^128) / (x^128 + x^7 + x^2 + x + 1)."""
    val = int.from_bytes(blk, "big")
    lsb = val & 1
    out = val >> 1
    if lsb:
        out ^= (1 << 127) ^ 0x43  # (x^128 + x^7 + x^2 + x + 1) >> 1 = 0x80..0043
    return out.to_bytes(16, "big")


def _ntz(i: int) -> int:
    c = 0
    while (i & 1) == 0:
        i >>= 1
        c += 1
    return c


def _l_table(l0: bytes, count: int) -> list[bytes]:
    tbl = [l0]
    for _ in range(count):
        tbl.append(_dbl128(tbl[-1]))
    return tbl


def aes_ocb1_encrypt(key: bytes, nonce16: bytes, plaintext: bytes, *, tag_len: int = 16) -> Tuple[bytes, bytes]:
    if len(nonce16) != 16:
        raise ValueError("OCB1 requires 16-byte nonce")
    aes = AesCipher(key)
    l0 = aes.encrypt_block(bytes(16))
    l_inv = _inv2_128(l0)
    r = aes.encrypt_block(_xor16(nonce16, l0))
    l_tbl = _l_table(l0, 32)

    m = max(1, (len(plaintext) + 15) // 16)
    offset = r
    ct = bytearray()
    checksum = bytes(16)

    for i in range(1, m):
        offset = _xor16(offset, l_tbl[_ntz(i)])
        p_i = plaintext[16 * (i - 1) : 16 * i]
        c_i = _xor16(aes.encrypt_block(_xor16(p_i, offset)), offset)
        ct.extend(c_i)
        checksum = _xor16(checksum, p_i)

    # Final block m (may be 0..16 bytes)
    offset = _xor16(offset, l_tbl[_ntz(m)])
    p_m = plaintext[16 * (m - 1) :]
    len_blk = (len(p_m) * 8).to_bytes(16, "big")
    y_m = aes.encrypt_block(_xor16(_xor16(len_blk, l_inv), offset))
    c_m = bytes(a ^ b for a, b in zip(p_m, y_m))
    ct.extend(c_m)

    c_m_pad = c_m + bytes(16 - len(c_m))
    checksum = _xor16(_xor16(checksum, c_m_pad), y_m)
    tag = aes.encrypt_block(_xor16(checksum, offset))[:tag_len]
    return bytes(ct), tag


def aes_ocb1_decrypt(key: bytes, nonce16: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    if len(nonce16) != 16:
        raise ValueError("OCB1 requires 16-byte nonce")
    aes = AesCipher(key)
    l0 = aes.encrypt_block(bytes(16))
    l_inv = _inv2_128(l0)
    r = aes.encrypt_block(_xor16(nonce16, l0))
    l_tbl = _l_table(l0, 32)

    m = max(1, (len(ciphertext) + 15) // 16)
    offset = r
    pt = bytearray()
    checksum = bytes(16)

    for i in range(1, m):
        offset = _xor16(offset, l_tbl[_ntz(i)])
        c_i = ciphertext[16 * (i - 1) : 16 * i]
        p_i = _xor16(aes.decrypt_block(_xor16(c_i, offset)), offset)
        pt.extend(p_i)
        checksum = _xor16(checksum, p_i)

    offset = _xor16(offset, l_tbl[_ntz(m)])
    c_m = ciphertext[16 * (m - 1) :]
    len_blk = (len(c_m) * 8).to_bytes(16, "big")
    y_m = aes.encrypt_block(_xor16(_xor16(len_blk, l_inv), offset))
    p_m = bytes(a ^ b for a, b in zip(c_m, y_m))
    pt.extend(p_m)

    c_m_pad = c_m + bytes(16 - len(c_m))
    checksum = _xor16(_xor16(checksum, c_m_pad), y_m)
    expected = aes.encrypt_block(_xor16(checksum, offset))[: len(tag)]
    if expected != tag:
        raise ValueError("AES-OCB1 authentication tag mismatch")
    return bytes(pt)


class AesOcb1Cipher:
    name = "AES-OCB1"

    def __init__(self, key: bytes, *, variant: str = "AES-128-OCB1", nonce: bytes | None = None):
        self.key = bytes(key)
        self.variant = variant
        self.nonce = bytes(nonce) if nonce is not None else bytes(range(16))

    def encrypt_block(self, pt: bytes) -> bytes:
        ct, tag = aes_ocb1_encrypt(self.key, self.nonce, pt)
        return ct + tag

    def decrypt_block(self, ct_tag: bytes) -> bytes:
        if len(ct_tag) < 16:
            raise ValueError("ciphertext+tag must be at least 16 bytes")
        return aes_ocb1_decrypt(self.key, self.nonce, ct_tag[:-16], ct_tag[-16:])

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
