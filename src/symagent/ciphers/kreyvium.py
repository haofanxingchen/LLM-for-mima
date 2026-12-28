"""Kreyvium FHE-friendly 128-bit stream cipher reference implementation (Canteaut et al., ToSC 2016).

Follows Canteaut, Carpov, Fontaine, Lepoint, Naya-Plasencia, Paillier & Sirdey
(FSE 2016 / ToSC 2016):
- Extends Trivium (288-bit state: 93/84/111-bit NFSRs) to 128-bit security by adding
  two 128-bit pure rotating registers K* and IV* injected linearly into the feedback
  and output (preserving Trivium's low multiplicative depth for FHE transciphering!)
- 128-bit key, 128-bit IV, 1152 initialization clocks; landmark target of ePrint
  2024/342 899-round cube/superpoly attack.
"""
from __future__ import annotations

from typing import List, Optional


class KreyviumCipher:
    """Kreyvium 128-bit FHE-friendly stream cipher (ToSC 2016, 1152 init clocks)."""

    key_bytes = 16
    iv_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None,
                 init_clocks: int = 1152, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Kreyvium requires a 16-byte (128-bit) key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "Kreyvium"
        self.init_clocks = init_clocks

    def _init_state(self):
        # Unpack 128 key bits and 128 IV bits (LSB-first per byte, standard eSTREAM/Trivium convention)
        k_bits = [(self.key[i >> 3] >> (i & 7)) & 1 for i in range(128)]
        iv_bits = [(self.nonce[i >> 3] >> (i & 7)) & 1 for i in range(128)]
        # Register A (93 bits): K_0..K_92
        a = k_bits[:93]
        # Register B (84 bits): IV_0..IV_83
        b = iv_bits[:84]
        # Register C (111 bits): IV_84..IV_127 (44 bits) || 1^66 || 0
        c = iv_bits[84:128] + [1] * 66 + [0]
        # Rotating 128-bit K* and IV* initialized in reverse order per Canteaut et al. §3.2
        k_star = list(reversed(k_bits))
        iv_star = list(reversed(iv_bits))
        return a, b, c, k_star, iv_star

    @staticmethod
    def _step(a: List[int], b: List[int], c: List[int], k_star: List[int], iv_star: List[int]) -> int:
        # 1-indexed taps from Canteaut et al. (FSE 2016):
        # t1 = s66 ^ s93, t2 = s162 ^ s177, t3 = s243 ^ s288 ^ K*_128
        # z  = t1 ^ t2 ^ t3
        # t1' = t1 ^ (s91 & s92) ^ s171 ^ IV*_128
        # t2' = t2 ^ (s175 & s176) ^ s264
        # t3' = t3 ^ (s286 & s287) ^ s69
        # Map to 0-based (a: 0..92 -> s1..s93, b: 0..83 -> s94..s177, c: 0..110 -> s178..s288)
        t1 = a[65] ^ a[92]
        t2 = b[68] ^ b[83]       # 162-94=68, 177-94=83
        t3 = c[65] ^ c[110] ^ k_star[127]  # 243-178=65, 288-178=110
        z = t1 ^ t2 ^ t3

        new_a = t3 ^ (c[108] & c[109]) ^ a[68]            # s286=c[108], s287=c[109], s69=a[68]
        new_b = t1 ^ (a[90] & a[91]) ^ b[77] ^ iv_star[127]  # s91=a[90], s92=a[91], s171=b[77]
        new_c = t2 ^ (b[81] & b[82]) ^ c[86]              # s175=b[81], s176=b[82], s264=c[86]

        a.pop(); a.insert(0, new_a)
        b.pop(); b.insert(0, new_b)
        c.pop(); c.insert(0, new_c)
        k_star.insert(0, k_star.pop())
        iv_star.insert(0, iv_star.pop())
        return z

    def keystream(self, nbytes: int) -> bytes:
        a, b, c, ks, ivs = self._init_state()
        for _ in range(self.init_clocks):
            self._step(a, b, c, ks, ivs)
        out = bytearray(nbytes)
        for byte_idx in range(nbytes):
            val = 0
            for bit in range(8):
                val |= self._step(a, b, c, ks, ivs) << bit
            out[byte_idx] = val
        return bytes(out)

    def encrypt(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(x ^ y for x, y in zip(data, ks))

    decrypt = encrypt

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt(bytes.fromhex(pt_hex)).hex()

    decrypt_hex = encrypt_hex
