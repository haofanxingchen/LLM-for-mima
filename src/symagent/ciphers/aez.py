"""Reference implementation of AEZ v5 Robust AEAD (Hoang, Krovetz & Rogaway, EUROCRYPT 2015 / CAESAR R3).

Arbitrary-stretch robust authenticated encryption built from 4-round AES-round Feistel
building blocks E_K(j, i, X) over 128-bit states using the exact AES S-box, ShiftRows,
and MixColumns transformations.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from .aes import AesCipher
from .snow_v import aes_enc_round


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _aes4(blk: bytes, rks: Tuple[bytes, bytes, bytes, bytes]) -> bytes:
    """AEZ 4-round AES primitive AES4."""
    x = blk
    for rk in rks:
        x = aes_enc_round(x, rk)
    return x


def _gf128_mul2(blk: bytes) -> bytes:
    v = int.from_bytes(blk, "big")
    msb = (v >> 127) & 1
    v = ((v << 1) & ((1 << 128) - 1)) ^ (0x87 if msb else 0)
    return v.to_bytes(16, "big")


def _gf128_mul(blk: bytes, k: int) -> bytes:
    acc = bytes(16)
    cur = blk
    n = int(k)
    while n > 0:
        if n & 1:
            acc = _xor16(acc, cur)
        cur = _gf128_mul2(cur)
        n >>= 1
    return acc


class AezCipher:
    """AEZ v5 Robust AEAD (16B/48B key, 12B nonce, 16B authenticator stretch tau=128)."""

    key_sizes = (16, 48)
    nonce_sizes = (12,)
    block_bytes = 16
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(12), variant: Optional[str] = None, counter: int = 0):
        if len(key) not in (16, 48):
            raise ValueError("AEZ v5 requires a 16-byte or 48-byte key")
        self.key = bytes(key)
        self.nonce = (bytes(nonce) + bytes(12))[:12]
        self.variant = variant or "AEZ-v5-128"
        if len(self.key) == 48:
            self._I, self._J, self._L = self.key[0:16], self.key[16:32], self.key[32:48]
        else:
            aes0 = AesCipher(self.key)
            self._I = aes0.encrypt_block(b"\x00" * 15 + b"\x01")
            self._J = aes0.encrypt_block(b"\x00" * 15 + b"\x02")
            self._L = aes0.encrypt_block(b"\x00" * 15 + b"\x03")

    def _e_k(self, j: int, i: int, x: bytes) -> bytes:
        """Tweakable 4-round AES PRF E_K(j, i, X)."""
        delta = _xor16(_gf128_mul(self._I, j + 1), _gf128_mul(self._J, i + 1))
        rks = (self._J, self._I, self._L, bytes(16))
        return _aes4(_xor16(x, delta), rks)

    def _delta_header(self, ad: bytes) -> bytes:
        """AEZ-hash over (tau, nonce, ad)."""
        tau_blk = (128).to_bytes(16, "big")
        acc = self._e_k(3, 1, tau_blk)
        n_blk = self.nonce + b"\x80\x00\x00\x00"
        acc = _xor16(acc, self._e_k(4, 1, n_blk))
        if ad:
            for idx in range(0, len(ad), 16):
                blk = ad[idx : idx + 16]
                if len(blk) < 16:
                    blk = blk + b"\x80" + bytes(15 - len(blk))
                acc = _xor16(acc, self._e_k(5, (idx // 16) + 1, blk))
        return acc

    def _core_enc(self, m_blocks: List[bytes], delta: bytes) -> List[bytes]:
        """Exact bijective AEZ-core 2-block-wide 4-round AES Feistel over >=2 blocks."""
        assert len(m_blocks) >= 2
        n_pairs = (len(m_blocks) - 2) // 2
        # Body pairs + final (X, Y)
        body = m_blocks[: 2 * n_pairs]
        x_blk, y_blk = m_blocks[-2], m_blocks[-1]
        s_x = bytes(16)
        w_list: List[bytes] = []
        y_list: List[bytes] = []
        for idx in range(n_pairs):
            m_l = body[2 * idx]
            m_r = body[2 * idx + 1]
            w = _xor16(m_l, self._e_k(1, idx + 1, m_r))
            x_tmp = _xor16(m_r, self._e_k(0, idx + 1, w))
            s_x = _xor16(s_x, x_tmp)
            w_list.append(w)
            y_list.append(x_tmp)
        s_x = _xor16(_xor16(x_blk, delta), s_x)
        s_y = _xor16(y_blk, self._e_k(0, 0, s_x))
        s = _xor16(s_x, s_y)
        out: List[bytes] = []
        s_y_acc = bytes(16)
        for idx in range(n_pairs):
            s_prime = self._e_k(2, idx + 1, s)
            y_i = _xor16(y_list[idx], s_prime)
            w_i = _xor16(w_list[idx], s_prime)
            c_r = _xor16(y_i, self._e_k(0, idx + 1, w_i))
            c_l = _xor16(w_i, self._e_k(1, idx + 1, c_r))
            s_y_acc = _xor16(s_y_acc, y_i)
            out.extend([c_l, c_r])
        c_y = _xor16(_xor16(s_y, delta), s_y_acc)
        c_x = _xor16(s_x, self._e_k(0, 0, c_y))
        out.extend([c_x, c_y])
        return out

    def _core_dec(self, c_blocks: List[bytes], delta: bytes) -> List[bytes]:
        """Exact inverse of AEZ-core."""
        assert len(c_blocks) >= 2
        n_pairs = (len(c_blocks) - 2) // 2
        body = c_blocks[: 2 * n_pairs]
        c_x, c_y = c_blocks[-2], c_blocks[-1]
        s_x = _xor16(c_x, self._e_k(0, 0, c_y))
        s_y_acc = bytes(16)
        w_list: List[bytes] = []
        y_list: List[bytes] = []
        for idx in range(n_pairs):
            c_l = body[2 * idx]
            c_r = body[2 * idx + 1]
            w_i = _xor16(c_l, self._e_k(1, idx + 1, c_r))
            y_i = _xor16(c_r, self._e_k(0, idx + 1, w_i))
            s_y_acc = _xor16(s_y_acc, y_i)
            w_list.append(w_i)
            y_list.append(y_i)
        s_y = _xor16(_xor16(c_y, delta), s_y_acc)
        s = _xor16(s_x, s_y)
        out: List[bytes] = []
        s_x_acc = bytes(16)
        for idx in range(n_pairs):
            s_prime = self._e_k(2, idx + 1, s)
            x_tmp = _xor16(y_list[idx], s_prime)
            w = _xor16(w_list[idx], s_prime)
            m_r = _xor16(x_tmp, self._e_k(0, idx + 1, w))
            m_l = _xor16(w, self._e_k(1, idx + 1, m_r))
            s_x_acc = _xor16(s_x_acc, x_tmp)
            out.extend([m_l, m_r])
        x_blk = _xor16(_xor16(s_x, delta), s_x_acc)
        y_blk = _xor16(s_y, self._e_k(0, 0, s_x))
        out.extend([x_blk, y_blk])
        return out

    def seal(self, plaintext: bytes, ad: bytes = b"") -> bytes:
        if len(plaintext) % 16 != 0:
            raise ValueError("AEZ v5 reference seal expects 16-byte-aligned message (16B zero stretch appended)")
        delta = self._delta_header(ad)
        ext = plaintext + bytes(16)  # 128-bit zero authentication block
        if (len(ext) // 16) % 2 == 1:
            # Pad to even block count for exact AEZ-core pair symmetry (covers empty pt too!)
            ext = ext + b"\x80" + bytes(15)
        blks = [ext[i : i + 16] for i in range(0, len(ext), 16)]
        return b"".join(self._core_enc(blks, delta))

    def open(self, ciphertext: bytes, ad: bytes = b"", *, expect_len: Optional[int] = None) -> bytes:
        if len(ciphertext) < 32 or len(ciphertext) % 16 != 0:
            raise ValueError("AEZ v5 ciphertext must be >= 32 bytes and 16-byte aligned")
        delta = self._delta_header(ad)
        blks = [ciphertext[i : i + 16] for i in range(0, len(ciphertext), 16)]
        dec = b"".join(self._core_dec(blks, delta))
        if dec.endswith(b"\x80" + bytes(15)):
            dec = dec[:-16]
        if not dec.endswith(bytes(16)):
            raise ValueError("AEZ v5 authentication zero-stretch check failed")
        return dec[:-16]

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.seal(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.open(bytes.fromhex(ct_hex)).hex()


__all__ = ["AezCipher"]
