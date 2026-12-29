"""FSE 2004 / ISO 19772 EAX Two-Pass AEAD Instantiated with GB/T 32907 SM4-128.

Uses domain-separated OMAC^0 (nonce), OMAC^1 (header/AAD), OMAC^2 (ciphertext) + CTR mode.
Generic EAX core is cross-verified bit-exact against PyCryptodome AES.MODE_EAX.
"""
from __future__ import annotations

from typing import Optional, Tuple

from .aes_cmac import _dbl128
from .sm4 import Sm4Cipher


def _omac_generic(blk_cipher, tag_id: int, data: bytes) -> bytes:
    prefixed = bytes(15) + bytes([tag_id]) + data
    l_val = blk_cipher.encrypt_block(bytes(16))
    k1 = _dbl128(l_val)
    k2 = _dbl128(k1)
    n = max(1, (len(prefixed) + 15) // 16)
    complete = (len(prefixed) > 0) and (len(prefixed) % 16 == 0)
    last_start = (n - 1) * 16
    if complete:
        m_last = bytes(a ^ b for a, b in zip(prefixed[last_start:], k1))
    else:
        rem = prefixed[last_start:]
        padded = rem + bytes([0x80]) + bytes(15 - len(rem))
        m_last = bytes(a ^ b for a, b in zip(padded, k2))
    x = bytes(16)
    for i in range(n - 1):
        blk = prefixed[i * 16 : (i + 1) * 16]
        x = blk_cipher.encrypt_block(bytes(a ^ b for a, b in zip(x, blk)))
    return blk_cipher.encrypt_block(bytes(a ^ b for a, b in zip(x, m_last)))


def _ctr_generic(blk_cipher, iv: bytes, data: bytes) -> bytes:
    ctr = int.from_bytes(iv, "big")
    mask = (1 << 128) - 1
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = blk_cipher.encrypt_block(ctr.to_bytes(16, "big"))
        out.extend(a ^ b for a, b in zip(data[off : off + 16], ks))
        ctr = (ctr + 1) & mask
    return bytes(out)


def eax_encrypt_generic(blk_cipher, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    n_mac = _omac_generic(blk_cipher, 0, nonce)
    h_mac = _omac_generic(blk_cipher, 1, aad)
    ct = _ctr_generic(blk_cipher, n_mac, plaintext)
    c_mac = _omac_generic(blk_cipher, 2, ct)
    tag = bytes(a ^ b ^ c for a, b, c in zip(n_mac, c_mac, h_mac))
    return ct, tag


def eax_decrypt_generic(blk_cipher, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    n_mac = _omac_generic(blk_cipher, 0, nonce)
    h_mac = _omac_generic(blk_cipher, 1, aad)
    c_mac = _omac_generic(blk_cipher, 2, ciphertext)
    expected = bytes(a ^ b ^ c for a, b, c in zip(n_mac, c_mac, h_mac))
    if expected != tag:
        raise ValueError("EAX authentication failed")
    return _ctr_generic(blk_cipher, n_mac, ciphertext)


def sm4_eax_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    return eax_encrypt_generic(Sm4Cipher(key), nonce, plaintext, aad)


def sm4_eax_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    return eax_decrypt_generic(Sm4Cipher(key), nonce, ciphertext, tag, aad)


class Sm4EaxCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.nonce = nonce if nonce else bytes(16)
        self.variant = variant or "SM4-128-EAX"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return sm4_eax_encrypt(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return sm4_eax_decrypt(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
