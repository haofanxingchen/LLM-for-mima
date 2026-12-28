"""SM4-CCM (IETF RFC 8998 TLS_SM4_CCM_SM3 / GB/T 36624 / NIST SP 800-38C).

Pure-Python Counter with CBC-MAC (CCM) authenticated encryption instantiated
with SymAgent's verified SM4-128 block cipher (L=3 / 12-byte nonce / 16-byte tag
per RFC 8998). Exact RFC 3610 formatting verified against AES-CCM reference!
"""

from __future__ import annotations

from typing import Tuple

from .sm4 import Sm4Cipher


def _ccm_cbc_mac(blk_cipher, nonce: bytes, plaintext: bytes, aad: bytes, tag_len: int) -> bytes:
    q = 15 - len(nonce)
    if not (2 <= q <= 8):
        raise ValueError("CCM nonce length must be in 7..13 bytes")
    flags = ((1 if aad else 0) << 6) | (((tag_len - 2) // 2) << 3) | (q - 1)
    b0 = bytes([flags]) + nonce + len(plaintext).to_bytes(q, "big")
    x = blk_cipher.encrypt_block(b0)

    if aad:
        if len(aad) < (1 << 16) - (1 << 8):
            a_buf = len(aad).to_bytes(2, "big") + aad
        elif len(aad) < (1 << 32):
            a_buf = b"\xff\xfe" + len(aad).to_bytes(4, "big") + aad
        else:
            a_buf = b"\xff\xff" + len(aad).to_bytes(8, "big") + aad
        rem = (-len(a_buf)) % 16
        a_buf += bytes(rem)
        for off in range(0, len(a_buf), 16):
            x = blk_cipher.encrypt_block(bytes(a ^ b for a, b in zip(x, a_buf[off : off + 16])))

    if plaintext:
        rem = (-len(plaintext)) % 16
        p_buf = plaintext + bytes(rem)
        for off in range(0, len(p_buf), 16):
            x = blk_cipher.encrypt_block(bytes(a ^ b for a, b in zip(x, p_buf[off : off + 16])))
    return x[:tag_len]


def _ccm_ctr(blk_cipher, nonce: bytes, data: bytes, start_ctr: int) -> bytes:
    q = 15 - len(nonce)
    flags = q - 1
    out = bytearray()
    ctr = start_ctr
    for off in range(0, len(data), 16):
        a_i = bytes([flags]) + nonce + ctr.to_bytes(q, "big")
        ks = blk_cipher.encrypt_block(a_i)
        blk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(blk, ks))
        ctr += 1
    return bytes(out)


def sm4_ccm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"", *, tag_len: int = 16) -> Tuple[bytes, bytes]:
    sm4 = Sm4Cipher(key)
    t = _ccm_cbc_mac(sm4, nonce, plaintext, aad, tag_len)
    s0 = _ccm_ctr(sm4, nonce, bytes(tag_len), 0)
    tag = bytes(a ^ b for a, b in zip(t, s0))
    ct = _ccm_ctr(sm4, nonce, plaintext, 1)
    return ct, tag


def sm4_ccm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    sm4 = Sm4Cipher(key)
    tag_len = len(tag)
    pt = _ccm_ctr(sm4, nonce, ciphertext, 1)
    t = _ccm_cbc_mac(sm4, nonce, pt, aad, tag_len)
    s0 = _ccm_ctr(sm4, nonce, bytes(tag_len), 0)
    expected = bytes(a ^ b for a, b in zip(t, s0))
    if expected != tag:
        raise ValueError("SM4-CCM authentication tag mismatch")
    return pt


class Sm4CcmCipher:
    name = "SM4-CCM"

    def __init__(self, key: bytes, *, variant: str = "SM4-128-CCM", nonce: bytes | None = None, aad: bytes = b"", tag_len: int = 16):
        if len(key) != 16:
            raise ValueError("SM4-CCM requires 16-byte SM4 key")
        self.key = bytes(key)
        self.variant = variant
        self.nonce = bytes(nonce) if nonce is not None else bytes(range(12))
        self.aad = bytes(aad)
        self.tag_len = 8 if "ccm-8" in variant.lower() else int(tag_len)

    def encrypt_block(self, pt: bytes) -> bytes:
        ct, tag = sm4_ccm_encrypt(self.key, self.nonce, pt, self.aad, tag_len=self.tag_len)
        return ct + tag

    def decrypt_block(self, ct_tag: bytes) -> bytes:
        if len(ct_tag) < self.tag_len:
            raise ValueError("ciphertext+tag too short")
        return sm4_ccm_decrypt(self.key, self.nonce, ct_tag[: -self.tag_len], ct_tag[-self.tag_len :], self.aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
