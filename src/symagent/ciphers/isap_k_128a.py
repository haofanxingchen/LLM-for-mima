"""Reference implementation of ISAP-K-128a v2.0 AEAD (NIST LWC Finalist).

Follows Dobraunig, Eichlseder, Mangard, Mendel & Unterluggauer (ToSC 2020 / NIST LWC v2.0):
- Exact FIPS 202 Keccak-p[400] permutation (25 x 16-bit lanes = 50 bytes, 20 max rounds);
- ISAP-K-128a parameters: r_H = 144 bits (18 bytes), r_B = 1 bit, s_H = 16, s_B = 1, s_E = 8, s_K = 8;
- Official 64-bit domain IVs: IV_A, IV_KA, IV_KE;
- 128-bit key, 128-bit nonce, 128-bit authentication tag (Encrypt-then-MAC).
"""
from __future__ import annotations

import hmac
import struct
from typing import List, Optional, Tuple

M16 = 0xFFFF

# Exact FIPS 202 Keccak rho rotation offsets (mod 16 for w=16)
_RHO = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

# Exact Keccak-f[400] 20 round constants (low 16 bits of standard Keccak RC[0..19])
_RC20 = (
    0x0001, 0x8082, 0x808A, 0x8000, 0x808B,
    0x0001, 0x8081, 0x8009, 0x008A, 0x0088,
    0x8009, 0x000A, 0x808B, 0x008B, 0x8089,
    0x8003, 0x8002, 0x0080, 0x800A, 0x000A,
)

# Official ISAP-K-128a v2.0 8-byte IVs: (type, k=128, r_H=144, r_B=1, s_H=16, s_B=1, s_E=8, s_K=8)
IV_A = bytes([0x01, 128, 144, 1, 16, 1, 8, 8])
IV_KA = bytes([0x02, 128, 144, 1, 16, 1, 8, 8])
IV_KE = bytes([0x03, 128, 144, 1, 16, 1, 8, 8])


def _rol16(x: int, r: int) -> int:
    r &= 15
    return (((x << r) | (x >> (16 - r))) & M16) if r else (x & M16)


def keccak_p400(state_bytes: bytearray, rounds: int) -> None:
    """In-place official FIPS 202 Keccak-p[400, rounds] permutation on a 50-byte state."""
    a = [[struct.unpack_from("<H", state_bytes, 2 * (x + 5 * y))[0] for y in range(5)] for x in range(5)]
    start = 20 - int(rounds)
    for r in range(start, 20):
        # Theta
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol16(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        # Rho & Pi
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol16(a[x][y], _RHO[x][y] % 16)
        # Chi
        for x in range(5):
            for y in range(5):
                a[x][y] = (b[x][y] ^ ((~b[(x + 1) % 5][y] & M16) & b[(x + 2) % 5][y])) & M16
        # Iota
        a[0][0] ^= _RC20[r]
    for y in range(5):
        for x in range(5):
            struct.pack_into("<H", state_bytes, 2 * (x + 5 * y), a[x][y])


class IsapK128aCipher:
    """ISAP-K-128a v2.0 Keccak-p[400] leakage-resilient AEAD (16B key, 16B nonce, 16B tag)."""

    key_bytes = 16
    nonce_bytes = 16
    tag_bytes = 16
    rate_bytes = 18
    rounds = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        self.key = (bytes(key) + bytes(16))[:16]
        self.nonce = (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "ISAP-K-128a"

    def _isap_rk(self, iv: bytes, y: bytes, out_bytes: int) -> bytes:
        s = bytearray(50)
        s[0:16] = self.key
        s[16:24] = iv
        keccak_p400(s, 8)
        total_bits = len(y) * 8
        for bit_idx in range(total_bits):
            bit = (y[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1
            if bit:
                s[0] ^= 0x80
            keccak_p400(s, 8 if bit_idx == total_bits - 1 else 1)
        return bytes(s[:out_bytes])

    def _isap_enc(self, data: bytes) -> bytes:
        if not data:
            return b""
        ke_star = self._isap_rk(IV_KE, self.nonce, 34)
        s = bytearray(ke_star + self.nonce)
        out = bytearray()
        for off in range(0, len(data), 18):
            keccak_p400(s, 8)
            blk = data[off : off + 18]
            out.extend(a ^ b for a, b in zip(blk, s[: len(blk)]))
        return bytes(out)

    def _isap_mac(self, ad: bytes, ct: bytes) -> bytes:
        s = bytearray(50)
        s[0:16] = self.nonce
        s[16:24] = IV_A
        keccak_p400(s, 16)
        ad_pad = ad + b"\x80"
        if len(ad_pad) % 18:
            ad_pad += bytes(18 - (len(ad_pad) % 18))
        for off in range(0, len(ad_pad), 18):
            for i in range(18):
                s[i] ^= ad_pad[off + i]
            keccak_p400(s, 16)
        s[49] ^= 0x01
        ct_pad = ct + b"\x80"
        if len(ct_pad) % 18:
            ct_pad += bytes(18 - (len(ct_pad) % 18))
        for off in range(0, len(ct_pad), 18):
            for i in range(18):
                s[i] ^= ct_pad[off + i]
            keccak_p400(s, 16)
        y = bytes(s[:16])
        ka_star = self._isap_rk(IV_KA, y, 16)
        s[0:16] = ka_star
        keccak_p400(s, 16)
        return bytes(s[:16])

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        ct = self._isap_enc(plaintext)
        tag = self._isap_mac(aad, ct)
        return ct, tag

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        expected = self._isap_mac(aad, ciphertext)
        if not hmac.compare_digest(expected, tag):
            raise ValueError("ISAP-K-128a authentication tag mismatch")
        return self._isap_enc(ciphertext)

    def encrypt_block(self, block: bytes) -> bytes:
        ct, tag = self.seal(block, b"")
        return ct + tag

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) < 16:
            raise ValueError("ISAP-K-128a ciphertext+tag must be at least 16 bytes")
        return self.open(block[:-16], block[-16:], b"")

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["IsapK128aCipher", "keccak_p400"]
