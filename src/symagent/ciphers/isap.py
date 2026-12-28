"""ISAP-A-128a v2.0 AEAD reference implementation (NIST LWC Finalist).

Follows Dobraunig, Eichlseder, Mangard, Mendel & Unterluggauer (ToSC 2020 / NIST LWC v2.0):
- Built on Ascon-p 320-bit permutation (reusing symagent.ciphers.ascon._permutation)
- Leakage-resilient sponge re-keying (r_B = 1 bit, s_B = 1, s_K = 12, s_E = 6, s_H = 12)
- 128-bit key, 128-bit nonce, 128-bit authentication tag (Encrypt-then-MAC).
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from .ascon import MASK64, _permutation as _ascon_p

# Official ISAP-A-128a v2.0 64-bit IVs: (type, 128, 64, 1, 12, 1, 6, 12)
IV_A = 0x018040010C01060C
IV_KA = 0x028040010C01060C
IV_KE = 0x038040010C01060C


def _state_to_bytes(s: List[int]) -> bytes:
    return b"".join((w & MASK64).to_bytes(8, "big") for w in s)


def _bytes_to_state(b: bytes) -> List[int]:
    return [int.from_bytes(b[i * 8 : (i + 1) * 8], "big") for i in range(5)]


class IsapA128aCipher:
    """ISAP-A-128a v2.0 leakage-resilient sponge AEAD (16B key, 16B nonce, 16B tag)."""

    key_bytes = 16
    nonce_bytes = 16
    tag_bytes = 16
    rate_bytes = 8

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("ISAP-A-128a requires a 16-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "ISAP-A-128a"

    def _isap_rk(self, iv: int, y: bytes, out_bytes: int) -> bytes:
        """ISAP sponge-based 1-bit-per-round re-keying function IsapRk."""
        k0 = int.from_bytes(self.key[:8], "big")
        k1 = int.from_bytes(self.key[8:], "big")
        s = [k0, k1, iv, 0, 0]
        _ascon_p(s, 12)
        total_bits = len(y) * 8
        for bit_idx in range(total_bits):
            byte = y[bit_idx >> 3]
            bit = (byte >> (7 - (bit_idx & 7))) & 1
            if bit:
                s[0] ^= 1 << 63
            _ascon_p(s, 12 if bit_idx == total_bits - 1 else 1)
        return _state_to_bytes(s)[:out_bytes]

    def _isap_enc(self, data: bytes) -> bytes:
        if not data:
            return b""
        # Derive 24-byte session key K* (192 bits) + 16-byte nonce -> 40-byte state
        ke_star = self._isap_rk(IV_KE, self.nonce, 24)
        s = _bytes_to_state(ke_star + self.nonce)
        out = bytearray()
        for off in range(0, len(data), 8):
            _ascon_p(s, 6)
            ks = (s[0] & MASK64).to_bytes(8, "big")
            blk = data[off : off + 8]
            out.extend(a ^ b for a, b in zip(blk, ks[: len(blk)]))
        return bytes(out)

    def _isap_mac(self, ad: bytes, ct: bytes) -> bytes:
        n0 = int.from_bytes(self.nonce[:8], "big")
        n1 = int.from_bytes(self.nonce[8:], "big")
        s = [n0, n1, IV_A, 0, 0]
        _ascon_p(s, 12)

        # Absorb AD with 10* padding (rate = 8 bytes, 12 rounds)
        ad_pad = ad + b"\x80"
        if len(ad_pad) % 8:
            ad_pad += bytes(8 - (len(ad_pad) % 8))
        for off in range(0, len(ad_pad), 8):
            s[0] ^= int.from_bytes(ad_pad[off : off + 8], "big")
            _ascon_p(s, 12)
        # Domain separation bit
        s[4] ^= 1

        # Absorb CT with 10* padding
        ct_pad = ct + b"\x80"
        if len(ct_pad) % 8:
            ct_pad += bytes(8 - (len(ct_pad) % 8))
        for off in range(0, len(ct_pad), 8):
            s[0] ^= int.from_bytes(ct_pad[off : off + 8], "big")
            _ascon_p(s, 12)

        # Finalize tag via re-keying IsapRk(IV_KA, y = S[:16])
        y = _state_to_bytes(s)[:16]
        ka_star = self._isap_rk(IV_KA, y, 16)
        s[0] = int.from_bytes(ka_star[:8], "big")
        s[1] = int.from_bytes(ka_star[8:], "big")
        _ascon_p(s, 12)
        return _state_to_bytes(s)[:16]

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        ct = self._isap_enc(plaintext)
        tag = self._isap_mac(ad, ct)
        return ct, tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        if self._isap_mac(ad, ciphertext) != tag:
            raise ValueError("ISAP-A-128a authentication tag mismatch")
        return self._isap_enc(ciphertext)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("ISAP-A-128a ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()
