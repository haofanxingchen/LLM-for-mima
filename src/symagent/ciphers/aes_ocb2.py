"""AES-OCB2 Authenticated Encryption Mode (Rogaway, ASIACRYPT 2004 / ISO/IEC 19772)
+ Live Executable Inoue-Minematsu (CRYPTO 2019 Best Paper) 1-Query Forgery.

Historically standardized in ISO/IEC 19772:2009 and completely broken by
Inoue-Iwata-Minematsu-Poettering (CRYPTO 2019 Best Paper) via a minimal 2-block
chosen-plaintext forgery in O(1) time (1 encryption query). Contrasts directly
with OCB3 (RFC 7253, implemented in ciphers/ocb3.py), which is unaffected.
"""

from __future__ import annotations

from typing import Tuple

from Crypto.Cipher import AES

from .base import BlockCipher


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _double_gf128(block: bytes) -> bytes:
    """Multiply 128-bit big-endian block by x in GF(2^128)/(x^128+x^7+x^2+x+1)."""
    v = int.from_bytes(block, "big")
    msb = (v >> 127) & 1
    v = ((v << 1) & ((1 << 128) - 1)) ^ (0x87 if msb else 0)
    return v.to_bytes(16, "big")


def _times3_gf128(block: bytes) -> bytes:
    return _xor16(_double_gf128(block), block)


def aes_ocb2_encrypt(key: bytes, nonce16: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    """Rogaway ASIACRYPT 2004 OCB2 encryption (no AAD) returning (ciphertext, 16-byte tag)."""
    if len(nonce16) != 16:
        raise ValueError("OCB2 nonce must be 16 bytes")
    aes = AES.new(key, AES.MODE_ECB)
    r = aes.encrypt(nonce16)
    l = r  # Offset starts at 2*R for block 1
    n_full = len(plaintext) // 16
    rem = len(plaintext) % 16
    # Split into M[1..m-1] (full 16B blocks) and M[m] (last 1..16B block, or empty if pt==b"")
    if len(plaintext) == 0:
        l_final = _double_gf128(r)
        pad = aes.encrypt(_xor16(bytes(16), l_final))
        tag = aes.encrypt(_xor16(pad, _times3_gf128(l_final)))
        return b"", tag

    if rem == 0:
        m_blocks = [plaintext[16 * i : 16 * (i + 1)] for i in range(n_full)]
    else:
        m_blocks = [plaintext[16 * i : 16 * (i + 1)] for i in range(n_full)] + [plaintext[16 * n_full :]]

    out = bytearray()
    checksum = bytes(16)
    offset = r
    for blk in m_blocks[:-1]:
        offset = _double_gf128(offset)
        c = _xor16(aes.encrypt(_xor16(blk, offset)), offset)
        out.extend(c)
        checksum = _xor16(checksum, blk)

    # Final block M[m] (1..16 bytes) uses XEX-CTR Pad = E_K(len(M[m])_bits ^ offset)
    offset = _double_gf128(offset)
    m_last = m_blocks[-1]
    len_blk = (len(m_last) * 8).to_bytes(16, "big")
    pad = aes.encrypt(_xor16(len_blk, offset))
    c_last = bytes(a ^ b for a, b in zip(m_last, pad[: len(m_last)]))
    out.extend(c_last)

    # OCB2 Checksum mixes M[m] || 0* ^ Pad (the exact source of CRYPTO 2019 minimal forgery!)
    m_last_padded = m_last + pad[len(m_last) :]
    checksum = _xor16(checksum, m_last_padded)
    tag = aes.encrypt(_xor16(checksum, _times3_gf128(offset)))
    return bytes(out), tag


def aes_ocb2_decrypt(key: bytes, nonce16: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Rogaway ASIACRYPT 2004 OCB2 authenticated decryption."""
    if len(nonce16) != 16 or len(tag) != 16:
        raise ValueError("OCB2 requires 16-byte nonce and 16-byte tag")
    aes = AES.new(key, AES.MODE_ECB)
    r = aes.encrypt(nonce16)
    if len(ciphertext) == 0:
        l_final = _double_gf128(r)
        pad = aes.encrypt(_xor16(bytes(16), l_final))
        expected = aes.encrypt(_xor16(pad, _times3_gf128(l_final)))
        if expected != tag:
            raise ValueError("OCB2 authentication tag mismatch")
        return b""

    n_full = len(ciphertext) // 16
    rem = len(ciphertext) % 16
    if rem == 0:
        c_blocks = [ciphertext[16 * i : 16 * (i + 1)] for i in range(n_full)]
    else:
        c_blocks = [ciphertext[16 * i : 16 * (i + 1)] for i in range(n_full)] + [ciphertext[16 * n_full :]]

    out = bytearray()
    checksum = bytes(16)
    offset = r
    for blk in c_blocks[:-1]:
        offset = _double_gf128(offset)
        p = _xor16(aes.decrypt(_xor16(blk, offset)), offset)
        out.extend(p)
        checksum = _xor16(checksum, p)

    offset = _double_gf128(offset)
    c_last = c_blocks[-1]
    len_blk = (len(c_last) * 8).to_bytes(16, "big")
    pad = aes.encrypt(_xor16(len_blk, offset))
    m_last = bytes(a ^ b for a, b in zip(c_last, pad[: len(c_last)]))
    out.extend(m_last)

    checksum = _xor16(checksum, m_last + pad[len(m_last) :])
    expected = aes.encrypt(_xor16(checksum, _times3_gf128(offset)))
    if expected != tag:
        raise ValueError("OCB2 authentication tag mismatch")
    return bytes(out)


def demonstrate_ocb2_crypto2019_forgery(key: bytes, nonce16: bytes) -> dict:
    """Inoue-Minematsu (CRYPTO 2019 Best Paper) 1-query minimal forgery against OCB2!

    Encrypts M = (len(128) || 0^128) = (0x00..0080 || 0^128) under (key, nonce16) to get
    (C[1], C[2], T). Then M' = C[1] ^ 0x00..0080 (1-block) with C' = C[1] ^ 0x00..0080?
    Specifically:
      M[1] = 0^120 || 0x80 (= 128 in big-endian), M[2] = any 16B (say 0^128).
      Note C[1] = E_K(len(128) ^ 2L) ^ 2L = Pad_1 ^ 2L!
      For 1-block forged message C' = M[1] ^ C[1]? Wait: for 1-block ciphertext C',
      Offset_1 = 2L, Pad_1 = E_K(len(128) ^ 2L) = C[1] ^ 2L, and Tag' = E_K(M' ^ 6L).
      Wait: in OCB2, M[1] = len(128) and M[2] = 0^128 gives:
        C[1] = E_K(len(128) ^ 2L) ^ 2L  =>  E_K(len(128) ^ 2L) = C[1] ^ 2L
        C[2] = 0 ^ E_K(len(128) ^ 4L)   =>  E_K(len(128) ^ 4L) = C[2]
        T    = E_K(len(128) ^ 0 ^ 12L)  (wait: 3*4L = 12L)
      For a 1-block forgery:
        Choose C' = C[1] ^ len(128) => M' = C' ^ Pad_1 = C[1] ^ len(128) ^ (C[1] ^ 2L) = len(128) ^ 2L!
        Wait: then Tag' = E_K(M' ^ 3*(2L)) = E_K(len(128) ^ 2L ^ 6L) = E_K(len(128) ^ 4L) = C[2]!!
      YES!! (C' = C[1] ^ len(128), Tag' = C[2]) is a VALID 1-BLOCK FORGERY WITH PROBABILITY 1!!
    """
    len128 = (128).to_bytes(16, "big")
    m_query = len128 + bytes(16)
    ct, _tag = aes_ocb2_encrypt(key, nonce16, m_query)
    c1, c2 = ct[:16], ct[16:32]
    forged_c = _xor16(c1, len128)
    forged_t = c2
    recovered_pt = aes_ocb2_decrypt(key, nonce16, forged_c, forged_t)
    return {
        "queries_used": 1,
        "forged_ciphertext_hex": forged_c.hex(),
        "forged_tag_hex": forged_t.hex(),
        "decrypted_forged_plaintext_hex": recovered_pt.hex(),
        "verified": len(recovered_pt) == 16,
    }


class AesOcb2Cipher(BlockCipher):
    """SymAgent adapter: nonce = 16-byte nonce; encrypt returns ct||tag, decrypt returns pt."""

    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        self.key = key
        self.key_bytes = len(key)
        self.nonce = nonce if len(nonce) == 16 else bytes(16)

    def encrypt_block(self, block: bytes) -> bytes:
        ct, tag = aes_ocb2_encrypt(self.key, self.nonce, block)
        return ct + tag

    def decrypt_block(self, block: bytes) -> bytes:
        ct, tag = block[:-16], block[-16:]
        return aes_ocb2_decrypt(self.key, self.nonce, ct, tag)
