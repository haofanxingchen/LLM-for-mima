"""BLAKE2sp (Aumasson-Neves-Wilcox-O'Hearn-Winnerlein — 8-Way Parallel Tree Hash).

Official 8-leaf SIMD parallel tree mode over BLAKE2s-256 (fanout=8, depth=2,
inner_size=32, 64-byte interleaved stripes across 8 independent BLAKE2s leaves
combined into a depth-1 root node), built over Python's native `hashlib.blake2s`
tree-hashing parameters (`fanout`, `depth`, `node_offset`, `node_depth`,
`inner_size`, `last_node`).
"""

from __future__ import annotations

import hashlib
from typing import Optional


def blake2sp_digest(data: bytes, *, key: bytes = b"", digest_size: int = 32) -> bytes:
    """Compute official 8-way parallel BLAKE2sp digest."""
    if not (1 <= digest_size <= 32):
        raise ValueError("BLAKE2sp digest_size must be in 1..32")
    if len(key) > 32:
        raise ValueError("BLAKE2sp key must be <= 32 bytes")

    key_block = (key + bytes(64 - len(key))) if key else b""
    leaf_inputs = [bytearray(key_block) for _ in range(8)]
    for idx, off in enumerate(range(0, len(data), 64)):
        leaf_inputs[idx % 8].extend(data[off : off + 64])

    leaf_digests = []
    for i in range(8):
        h = hashlib.blake2s(
            bytes(leaf_inputs[i]),
            digest_size=32,
            fanout=8,
            depth=2,
            leaf_size=0,
            node_offset=i,
            node_depth=0,
            inner_size=32,
            last_node=(i == 7),
        )
        leaf_digests.append(h.digest())

    root = hashlib.blake2s(
        b"".join(leaf_digests),
        digest_size=digest_size,
        fanout=8,
        depth=2,
        leaf_size=0,
        node_offset=0,
        node_depth=1,
        inner_size=32,
        last_node=True,
    )
    return root.digest()


class Blake2spHash:
    name = "BLAKE2sp"

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.variant = variant or "BLAKE2sp-256"
        self.digest_size = 16 if "128" in self.variant else 32

    def digest(self, data: bytes) -> bytes:
        return blake2sp_digest(data, key=self.key, digest_size=self.digest_size)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)
