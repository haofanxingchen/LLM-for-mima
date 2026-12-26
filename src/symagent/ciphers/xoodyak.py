"""Xoodyak (NIST LWC Finalist, Daemen et al.) Cyclist sponge hash & AEAD.

Built on the 384-bit Xoodoo[12] permutation in Cyclist hash mode (R_hash = 16 bytes,
256-bit digest) and keyed AEAD mode (R_kin = 44 bytes, R_kout = 24 bytes, 128-bit tag).
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

MASK32 = 0xFFFFFFFF

XOODOO_RC = (
    0x00000058, 0x00000038, 0x000003C0, 0x000000D0,
    0x00000120, 0x00000014, 0x00000060, 0x0000002C,
    0x00000380, 0x000000F0, 0x000001A0, 0x00000012,
)


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def xoodoo_perm(state_bytes: bytearray, rounds: int = 12) -> None:
    """In-place 384-bit Xoodoo[12] permutation on a 48-byte buffer."""
    a = list(struct.unpack("<12I", state_bytes))
    for r in range(12 - rounds, 12):
        # Theta
        p = [a[x] ^ a[4 + x] ^ a[8 + x] for x in range(4)]
        e = [_rotl32(p[(x - 1) & 3], 5) ^ _rotl32(p[(x - 1) & 3], 14) for x in range(4)]
        for x in range(4):
            a[x] ^= e[x]; a[4 + x] ^= e[x]; a[8 + x] ^= e[x]
        # Rho-west
        a[4], a[5], a[6], a[7] = a[7], a[4], a[5], a[6]
        for x in range(4):
            a[8 + x] = _rotl32(a[8 + x], 11)
        # Iota
        a[0] ^= XOODOO_RC[r]
        # Chi
        for x in range(4):
            b0 = (~a[4 + x] & MASK32) & a[8 + x]
            b1 = (~a[8 + x] & MASK32) & a[x]
            b2 = (~a[x] & MASK32) & a[4 + x]
            a[x] ^= b0; a[4 + x] ^= b1; a[8 + x] ^= b2
        # Rho-east
        for x in range(4):
            a[4 + x] = _rotl32(a[4 + x], 1)
        a[8], a[9], a[10], a[11] = (
            _rotl32(a[10], 8), _rotl32(a[11], 8),
            _rotl32(a[8], 8), _rotl32(a[9], 8),
        )
    state_bytes[:] = struct.pack("<12I", *a)


class _Cyclist:
    def __init__(self, key: bytes = b""):
        self.state = bytearray(48)
        self.phase = "up"
        self.mode = "hash" if not key else "keyed"
        self.r_absorb = 16 if not key else 44
        self.r_squeeze = 16 if not key else 24
        if key:
            self._absorb_key(key)

    def _down(self, xi: bytes, cd: int) -> None:
        for i, b in enumerate(xi):
            self.state[i] ^= b
        self.state[len(xi)] ^= 0x01
        self.state[47] ^= cd if self.mode == "keyed" else (cd & 0x01)
        self.phase = "down"

    def _up(self, length: int, cu: int) -> bytes:
        if self.mode == "keyed":
            self.state[47] ^= cu
        xoodoo_perm(self.state, 12)
        self.phase = "up"
        return bytes(self.state[:length])

    def _absorb_any(self, x: bytes, r: int, cd: int) -> None:
        pos = 0
        first = True
        while first or pos < len(x):
            if self.phase != "up":
                self._up(0, 0x00)
            chunk = x[pos : pos + r]
            self._down(chunk, cd if first else 0x00)
            pos += len(chunk)
            first = False

    def _absorb_key(self, key: bytes) -> None:
        buf = key + b"\x00"  # empty id
        self._absorb_any(buf, 44, 0x02)

    def absorb(self, x: bytes) -> None:
        self._absorb_any(x, self.r_absorb, 0x03)

    def squeeze_any(self, length: int, cu: int) -> bytes:
        out = bytearray()
        first = True
        while len(out) < length:
            take = min(self.r_squeeze, length - len(out))
            if first:
                out.extend(self._up(take, cu))
                first = False
            else:
                self._down(b"", 0x00)
                out.extend(self._up(take, 0x00))
        return bytes(out)

    def crypt(self, data: bytes, decrypt: bool = False) -> bytes:
        out = bytearray()
        pos = 0
        first = True
        while first or pos < len(data):
            chunk = data[pos : pos + 24]
            ks = self._up(len(chunk), 0x80 if first else 0x00)
            res = bytes(a ^ b for a, b in zip(chunk, ks))
            out.extend(res)
            self._down(res if decrypt else chunk, 0x00)
            pos += len(chunk)
            first = False
        return bytes(out)


def xoodyak_hash(data: bytes, out_len: int = 32) -> bytes:
    c = _Cyclist()
    c.absorb(data)
    return c.squeeze_any(out_len, 0x40)


class XoodyakCipher:
    """Xoodyak NIST LWC Finalist (Hash mode when key is empty; AEAD mode when 16-byte key given)."""

    def __init__(
        self,
        key: bytes = b"",
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        self.key = key
        self.nonce = nonce
        self.variant = variant or ("Xoodyak-AEAD" if key else "Xoodyak-Hash")

    def digest(self, data: bytes) -> bytes:
        return xoodyak_hash(data, 32)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        c = _Cyclist(self.key)
        c.absorb(self.nonce)
        c.absorb(aad)
        ct = c.crypt(plaintext, decrypt=False)
        tag = c.squeeze_any(16, 0x40)
        return ct, tag

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        c = _Cyclist(self.key)
        c.absorb(self.nonce)
        c.absorb(aad)
        pt = c.crypt(ciphertext, decrypt=True)
        expected = c.squeeze_any(16, 0x40)
        if expected != tag:
            raise ValueError("Xoodyak authentication tag mismatch")
        return pt

    def encrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        if not self.key:
            return self.digest(data)
        ct, tag = self.seal(data, aad)
        return ct + tag

    def decrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < 16:
            raise ValueError("ciphertext too short")
        return self.open(data[:-16], data[-16:], aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
