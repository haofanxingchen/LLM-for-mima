"""Hash / XOF adapters for test-vector verification."""

from __future__ import annotations

import hashlib
from typing import Optional

from Crypto.Hash import keccak


class HashFunction:
    """A small adapter with `digest_hex` used by `symagent verify`.

    `test_vectors` stores `plaintext_hex` as the message and `ciphertext_hex`
    as the digest, which keeps the KB schema uniform across block ciphers and
    hash functions.
    """

    key_bytes = 0

    def __init__(self, slug: str, variant: Optional[str] = None):
        self.slug = slug.lower()
        self.variant = variant or ""
        self.block_bytes = 64 if self.slug != "sha512" else 128

    def _hash(self):
        v = self.variant.upper().replace(" ", "")
        if self.slug == "md5":
            return hashlib.md5()
        if self.slug == "sha1":
            return hashlib.sha1()
        if self.slug == "sm3":
            return hashlib.new("sm3")
        if self.slug == "sha256":
            if "224" in v:
                return hashlib.sha224()
            return hashlib.sha256()
        if self.slug == "sha512":
            if "224" in v:
                return hashlib.new("sha512_224")
            if "256" in v:
                return hashlib.new("sha512_256")
            return hashlib.sha512()
        if self.slug == "sha3":
            if "KECCAK" in v:
                return keccak.new(digest_bits=256)
            if "384" in v:
                return hashlib.sha3_384()
            if "512" in v:
                return hashlib.sha3_512()
            if "SHAKE128" in v:
                return hashlib.shake_128()
            if "SHAKE256" in v:
                return hashlib.shake_256()
            return hashlib.sha3_256()
        raise KeyError(f"no hash adapter for {self.slug}/{self.variant}")

    def digest(self, data: bytes) -> bytes:
        h = self._hash()
        h.update(data)
        v = self.variant.upper().replace(" ", "")
        if self.slug == "sha3" and "SHAKE128" in v:
            return h.digest(32)
        if self.slug == "sha3" and "SHAKE256" in v:
            return h.digest(64)
        return h.digest()

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()

    # Convenience aliases so the generic verification path can treat a hash
    # like a "block cipher" without special casing too much.
    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
