"""PHOTON-Beetle-AEAD[128] reference implementation (NIST LWC Finalist).

Follows Bao, Chakraborti, Datta, Guo, Nandi, Peyrin & Yasuda (NIST LWC Finalist v1):
- Underlying 256-bit permutation: PHOTON_256 (8x8 4-bit nibbles, 12 rounds,
  PRESENT S-box, ShiftRows, MixColumnsSerial over GF(2^4) / (x^4 + x + 1))
- Beetle combined sponge feedback mode: 128-bit rate, 128-bit key/nonce/tag.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

SBOX = (0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2)
RC = (1, 3, 7, 14, 13, 11, 6, 12, 9, 2, 5, 10)
IC = (0, 1, 3, 7, 15, 14, 12, 8)
# Serial MDS companion row for PHOTON_256: Z = [2, 4, 2, 11, 2, 8, 5, 6]
_Z256 = (2, 4, 2, 11, 2, 8, 5, 6)


def _gf16_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(4):
        if b & 1:
            res ^= a
        hi = a & 8
        a = (a << 1) & 0xF
        if hi:
            a ^= 0x3
        b >>= 1
    return res


def _build_m8() -> List[List[int]]:
    # Build M = A^8 where A is the 8x8 companion matrix with last row _Z256
    def matmul(x: List[List[int]], y: List[List[int]]) -> List[List[int]]:
        out = [[0] * 8 for _ in range(8)]
        for i in range(8):
            for j in range(8):
                acc = 0
                for k in range(8):
                    acc ^= _gf16_mul(x[i][k], y[k][j])
                out[i][j] = acc
        return out

    A = [[0] * 8 for _ in range(8)]
    for i in range(7):
        A[i][i + 1] = 1
    A[7] = list(_Z256)
    M = [[1 if i == j else 0 for j in range(8)] for i in range(8)]
    for _ in range(8):
        M = matmul(M, A)
    return M


_M256 = _build_m8()


def photon256_permutation(state: bytes) -> bytes:
    """Apply the 12-round 256-bit PHOTON_256 permutation (little-endian nibble packing)."""
    if len(state) != 32:
        raise ValueError("PHOTON_256 state must be 32 bytes")
    # Unpack 64 nibbles into 8x8 matrix (row-major, low nibble first per byte per NIST LWC ref)
    mat = [[0] * 8 for _ in range(8)]
    for i in range(32):
        r = (2 * i) // 8
        c = (2 * i) % 8
        mat[r][c] = state[i] & 0xF
        mat[r][c + 1] = (state[i] >> 4) & 0xF

    for rnd in range(12):
        # AddConstant
        for r in range(8):
            mat[r][0] ^= RC[rnd] ^ IC[r]
        # SubCells
        for r in range(8):
            for c in range(8):
                mat[r][c] = SBOX[mat[r][c]]
        # ShiftRows
        for r in range(1, 8):
            mat[r] = mat[r][r:] + mat[r][:r]
        # MixColumnsSerial
        nxt = [[0] * 8 for _ in range(8)]
        for c in range(8):
            for r in range(8):
                acc = 0
                for k in range(8):
                    acc ^= _gf16_mul(_M256[r][k], mat[k][c])
                nxt[r][c] = acc
        mat = nxt

    out = bytearray(32)
    for i in range(32):
        r = (2 * i) // 8
        c = (2 * i) % 8
        out[i] = (mat[r][c] & 0xF) | ((mat[r][c + 1] & 0xF) << 4)
    return bytes(out)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _shuffle(y: bytes) -> bytes:
    # Beetle Shuffle(Y1 || Y2) = Y2 || (Y1 >>> 1) on 64-bit little-endian halves
    y1 = int.from_bytes(y[:8], "little")
    y2 = y[8:]
    y1_rot = ((y1 >> 1) | ((y1 & 1) << 63)) & ((1 << 64) - 1)
    return y2 + y1_rot.to_bytes(8, "little")


def _ozs(blk: bytes, rate: int = 16) -> bytes:
    if len(blk) == rate:
        return blk
    return blk + b"\x01" + bytes(rate - len(blk) - 1)


def _rho(y: bytes, u: bytes, decrypt: bool = False) -> Tuple[bytes, bytes]:
    sh = _shuffle(y)
    if not decrypt:
        v = _xor(sh[: len(u)], u)
        yp = _xor(y, _ozs(u, 16))
        return yp, v
    m = _xor(sh[: len(u)], u)
    yp = _xor(y, _ozs(m, 16))
    return yp, m


class PhotonBeetleAeadCipher:
    """PHOTON-Beetle-AEAD[128] NIST LWC Finalist (16B key, 16B nonce, 16B tag)."""

    key_bytes = 16
    nonce_bytes = 16
    tag_bytes = 16
    rate_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("PHOTON-Beetle-AEAD[128] requires a 16-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "PHOTON-Beetle-AEAD[128]"

    def _domain_xor(self, state: bytes, c: int) -> bytes:
        s = bytearray(state)
        s[31] ^= (c & 0x07) << 5
        return bytes(s)

    def _run_ad(self, ad: bytes, msg_empty: bool) -> bytes:
        state = self.nonce + self.key
        if not ad and msg_empty:
            return self._domain_xor(state, 1)
        if ad:
            c0 = (3 if msg_empty else 1) if (len(ad) % 16 == 0) else (4 if msg_empty else 2)
            for off in range(0, len(ad), 16):
                state = photon256_permutation(state)
                blk = ad[off : off + 16]
                state = _xor(state[:16], _ozs(blk, 16)) + state[16:]
            state = self._domain_xor(state, c0)
        return state

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        state = self._run_ad(ad, msg_empty=(len(plaintext) == 0))
        ct = bytearray()
        if plaintext:
            c1 = (1 if ad else 5) if (len(plaintext) % 16 == 0) else (2 if ad else 6)
            for off in range(0, len(plaintext), 16):
                state = photon256_permutation(state)
                blk = plaintext[off : off + 16]
                yp, cblk = _rho(state[:16], blk, decrypt=False)
                state = yp + state[16:]
                ct.extend(cblk)
            state = self._domain_xor(state, c1)
        state = photon256_permutation(state)
        return bytes(ct), state[:16]

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        state = self._run_ad(ad, msg_empty=(len(ciphertext) == 0))
        pt = bytearray()
        if ciphertext:
            c1 = (1 if ad else 5) if (len(ciphertext) % 16 == 0) else (2 if ad else 6)
            for off in range(0, len(ciphertext), 16):
                state = photon256_permutation(state)
                blk = ciphertext[off : off + 16]
                yp, mblk = _rho(state[:16], blk, decrypt=True)
                state = yp + state[16:]
                pt.extend(mblk)
            state = self._domain_xor(state, c1)
        state = photon256_permutation(state)
        if state[:16] != tag:
            raise ValueError("PHOTON-Beetle-AEAD[128] authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("PHOTON-Beetle ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()
