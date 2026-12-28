"""Elephant-160 v2 (Dumbo) AEAD reference implementation (NIST LWC Finalist).

Follows Beyne, Chen, Dobraunig & Mennink (ToSC 2020 / NIST LWC Finalist v2):
- Underlying permutation: Spongent-pi[160] (160-bit state, 80 rounds)
- Key: 128 bits (16 bytes), Nonce: 96 bits (12 bytes), Tag: 64 bits (8 bytes)
- Parallelizable Encrypt-then-MAC with LFSR mask evolution phi_1 / phi_2.
"""
from __future__ import annotations

from typing import Optional, Tuple

from .spongent import spongent_pi160


def _rotl3(x: int) -> int:
    return ((x << 3) | (x >> 5)) & 0xFF


def _lfsr_step(mask: bytes) -> bytes:
    """Dumbo 20-byte LFSR mask transition (NIST LWC Elephant-160 v2)."""
    nxt = bytearray(20)
    nxt[:19] = mask[1:20]
    nxt[19] = (_rotl3(mask[0]) ^ (mask[3] << 7) ^ (mask[13] >> 7)) & 0xFF
    return bytes(nxt)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class Elephant160Cipher:
    """Elephant-160 v2 (Dumbo) NIST LWC Finalist AEAD (16B key, 12B nonce, 8B tag)."""

    key_bytes = 16
    nonce_bytes = 12
    tag_bytes = 8
    block_bytes = 20

    def __init__(self, key: bytes, nonce: bytes = bytes(12), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Elephant-160 requires a 16-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 12 else (nonce + bytes(12))[:12]
        self.variant = variant or "Elephant-160-v2"
        self._expanded_key = spongent_pi160(self.key + bytes(4))

    def _mask_block(self, a: int, b: int) -> bytes:
        # Compute phi_2^b(phi_1^a(K*)) where phi_1(x) = lfsr(x), phi_2(x) = lfsr(x) ^ x
        cur = self._expanded_key
        for _ in range(a):
            cur = _lfsr_step(cur)
        for _ in range(b):
            cur = _xor(_lfsr_step(cur), cur)
        return cur

    def _enc_block(self, idx: int, m_blk: bytes) -> bytes:
        mask = self._mask_block(idx, 1)
        inp = _xor(self.nonce + bytes(8), mask)
        ks = _xor(spongent_pi160(inp), mask)
        return _xor(m_blk, ks[: len(m_blk)])

    def _compute_tag(self, ad: bytes, ct: bytes) -> bytes:
        # AD stream: Nonce || AD || 0x01 || 0*
        ad_stream = self.nonce + ad + b"\x01"
        ad_blocks = [ad_stream[i : i + 20] for i in range(0, len(ad_stream), 20)]
        ad_blocks[-1] = ad_blocks[-1].ljust(20, b"\x00")
        tag = bytearray(ad_blocks[0])
        for i in range(1, len(ad_blocks)):
            mask = self._mask_block(i, 0)
            y = _xor(spongent_pi160(_xor(ad_blocks[i], mask)), mask)
            for j in range(20):
                tag[j] ^= y[j]

        # CT stream: CT || 0x01 || 0*
        ct_stream = ct + b"\x01"
        ct_blocks = [ct_stream[i : i + 20] for i in range(0, len(ct_stream), 20)]
        ct_blocks[-1] = ct_blocks[-1].ljust(20, b"\x00")
        for i, blk in enumerate(ct_blocks):
            mask = self._mask_block(i, 2)
            y = _xor(spongent_pi160(_xor(blk, mask)), mask)
            for j in range(20):
                tag[j] ^= y[j]

        # Finalize tag with mask(0, 0)
        m0 = self._mask_block(0, 0)
        final_state = _xor(spongent_pi160(_xor(bytes(tag), m0)), m0)
        return final_state[:8]

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        ct = bytearray()
        for idx, off in enumerate(range(0, len(plaintext), 20)):
            ct.extend(self._enc_block(idx, plaintext[off : off + 20]))
        ct_bytes = bytes(ct)
        tag = self._compute_tag(ad, ct_bytes)
        return ct_bytes, tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        exp_tag = self._compute_tag(ad, ciphertext)
        if exp_tag != tag:
            raise ValueError("Elephant-160 authentication tag mismatch")
        pt = bytearray()
        for idx, off in enumerate(range(0, len(ciphertext), 20)):
            pt.extend(self._enc_block(idx, ciphertext[off : off + 20]))
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 8:
            raise ValueError("Elephant-160 ciphertext too short for 8-byte tag")
        return self.open(raw[:-8], raw[-8:]).hex()
