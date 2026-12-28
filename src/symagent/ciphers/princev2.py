"""PRINCEv2 low-latency 64-bit block cipher reference implementation (Bozilov et al., SAC 2020).

Follows Bozilov, Eichlseder, Knežević, Lambin, Leander, Moos, Nikov, Rasoolzadeh,
Todo & Wiemer (SAC 2020 / ePrint 2020/1269):
- Removes PRINCE's dedicated whitening key k0', alternating k0 / k1 across all 12 rounds
- Alternating alpha/beta round constants: RC_i ^ RC_{11-i} = beta (even i) or alpha (odd i)
- Middle layer R_0 = S^-1 o (+(k1 ^ beta)) o M' o (+k0) o S
- Verified bit-for-bit against SAC 2020 Appendix B official KAT
  (k0=0123456789abcdef, k1=fedcba9876543210, PT=0123456789abcdef -> 603cd95fa72a8704).
"""
from __future__ import annotations

from typing import Optional

from .prince import ALPHA, MASK64, RC as _PRINCE_RC, SBOX, SBOX_INV, _m_inv_layer, _m_layer, _m_prime, _s_inv_layer, _s_layer

BETA = 0x3F84D5B5B5470917
RC_V2 = tuple(
    list(_PRINCE_RC[:6])
    + [_PRINCE_RC[11 - i] ^ (BETA if (11 - i) % 2 == 0 else ALPHA) for i in range(6, 12)]
)


class PrinceV2Cipher:
    """PRINCEv2 64-bit block / 128-bit key / 12-round low-latency block cipher (SAC 2020)."""

    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) != 16:
            raise ValueError("PRINCEv2 requires a 16-byte (128-bit) key")
        self.key = key
        self.variant = variant or "PRINCEv2"
        self.k0 = int.from_bytes(key[:8], "big")
        self.k1 = int.from_bytes(key[8:], "big")

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("PRINCEv2 block must be 8 bytes")
        s = int.from_bytes(block, "big") ^ self.k0 ^ RC_V2[0]
        for r in range(1, 6):
            rk = self.k1 if (r % 2 == 1) else self.k0
            s = _m_layer(_s_layer(s)) ^ RC_V2[r] ^ rk
        # Middle layer R_0: S -> XOR k0 -> M' -> XOR (k1 ^ BETA) -> S^-1
        s = _s_inv_layer(_m_prime(_s_layer(s) ^ self.k0) ^ self.k1 ^ BETA)
        for r in range(6, 11):
            rk = self.k0 if (r % 2 == 0) else self.k1
            s = _s_inv_layer(_m_inv_layer(s ^ RC_V2[r] ^ rk))
        return ((s ^ self.k1 ^ RC_V2[11]) & MASK64).to_bytes(8, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("PRINCEv2 block must be 8 bytes")
        s = int.from_bytes(block, "big") ^ self.k1 ^ RC_V2[11]
        for r in range(10, 5, -1):
            rk = self.k0 if (r % 2 == 0) else self.k1
            s = _m_layer(_s_layer(s)) ^ RC_V2[r] ^ rk
        # Exact inverse of middle layer R_0 (since M' is an involution!)
        s = _s_inv_layer(_m_prime(_s_layer(s) ^ self.k1 ^ BETA) ^ self.k0)
        for r in range(5, 0, -1):
            rk = self.k1 if (r % 2 == 1) else self.k0
            s = _s_inv_layer(_m_inv_layer(s ^ RC_V2[r] ^ rk))
        return ((s ^ self.k0 ^ RC_V2[0]) & MASK64).to_bytes(8, "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
