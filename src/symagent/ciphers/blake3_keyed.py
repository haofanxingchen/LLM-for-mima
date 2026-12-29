"""BLAKE3 Keyed Hashing / MAC Mode (Official BLAKE3 Spec Section 2.2).

Uses the 32-byte key directly as the initial chaining value with domain flag
``KEYED_HASH = 1 << 4`` across all chunk, parent, and root compressions,
achieving full 256-bit PRF/MAC security without HMAC double-pass overhead.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .blake3 import (
    BLOCK_LEN,
    CHUNK_END,
    CHUNK_LEN,
    CHUNK_START,
    PARENT,
    _first_8,
    _output_bytes,
    _words_from_le,
    compress_rounds,
)

KEYED_HASH = 1 << 4


def _blake3_mode_digest(
    data: bytes,
    key_words: Tuple[int, ...],
    base_flags: int,
    out_len: int = 32,
) -> bytes:
    cv_stack: List[Tuple[int, ...]] = []
    chunk_counter = 0
    pos = 0
    total_len = len(data)

    def _chunk_output(chunk: bytes, counter: int) -> Tuple[Tuple[int, ...], List[int], int, int, int]:
        cv = key_words
        if len(chunk) == 0:
            return cv, [0] * 16, counter, 0, base_flags | CHUNK_START | CHUNK_END
        offset = 0
        blocks_compressed = 0
        while len(chunk) - offset > BLOCK_LEN:
            blk = chunk[offset : offset + BLOCK_LEN]
            flags = base_flags | (CHUNK_START if blocks_compressed == 0 else 0)
            cv = _first_8(compress_rounds(cv, _words_from_le(blk), counter, BLOCK_LEN, flags, rounds=7))
            offset += BLOCK_LEN
            blocks_compressed += 1
        last_blk = chunk[offset:]
        flags = base_flags | CHUNK_END | (CHUNK_START if blocks_compressed == 0 else 0)
        return cv, _words_from_le(last_blk), counter, len(last_blk), flags

    def _parent_output(left_cv: Tuple[int, ...], right_cv: Tuple[int, ...]) -> Tuple[Tuple[int, ...], List[int], int, int, int]:
        return key_words, list(left_cv) + list(right_cv), 0, BLOCK_LEN, base_flags | PARENT

    def _add_chunk_cv(new_cv: Tuple[int, ...], total_chunks: int) -> None:
        while (total_chunks & 1) == 0:
            left_cv = cv_stack.pop()
            p_cv, p_bw, p_ctr, p_blen, p_flags = _parent_output(left_cv, new_cv)
            new_cv = _first_8(compress_rounds(p_cv, p_bw, p_ctr, p_blen, p_flags, rounds=7))
            total_chunks >>= 1
        cv_stack.append(new_cv)

    if total_len == 0:
        cv, bw, ctr, blen, flags = _chunk_output(b"", 0)
        return _output_bytes(cv, bw, ctr, blen, flags, out_len)

    while pos < total_len:
        end = min(pos + CHUNK_LEN, total_len)
        chunk = data[pos:end]
        is_last = end == total_len
        cv, bw, ctr, blen, flags = _chunk_output(chunk, chunk_counter)
        chunk_counter += 1
        pos = end
        if is_last:
            if not cv_stack:
                return _output_bytes(cv, bw, ctr, blen, flags, out_len)
            right_cv = _first_8(compress_rounds(cv, bw, ctr, blen, flags, rounds=7))
            while len(cv_stack) > 1:
                left_cv = cv_stack.pop()
                p_cv, p_bw, p_ctr, p_blen, p_flags = _parent_output(left_cv, right_cv)
                right_cv = _first_8(compress_rounds(p_cv, p_bw, p_ctr, p_blen, p_flags, rounds=7))
            p_cv, p_bw, p_ctr, p_blen, p_flags = _parent_output(cv_stack.pop(), right_cv)
            return _output_bytes(p_cv, p_bw, p_ctr, p_blen, p_flags, out_len)
        chunk_cv = _first_8(compress_rounds(cv, bw, ctr, blen, flags, rounds=7))
        _add_chunk_cv(chunk_cv, chunk_counter)
    raise RuntimeError("unreachable")


def blake3_keyed_mac(key: bytes, data: bytes, out_len: int = 32) -> bytes:
    """Compute BLAKE3 keyed MAC digest using a 32-byte key."""
    if len(key) != 32:
        raise ValueError("BLAKE3 keyed mode requires a 32-byte key")
    key_words = struct.unpack("<8I", key)
    return _blake3_mode_digest(data, key_words, KEYED_HASH, out_len=out_len)


class Blake3KeyedMac:
    name = "BLAKE3-Keyed"
    key_bytes = 32
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        if len(key) != 32:
            raise ValueError("BLAKE3-Keyed requires a 32-byte key")
        self.key = bytes(key)
        self.variant = variant or "BLAKE3-Keyed-256"
        self.out_len = int(counter) if counter > 0 else 32

    def digest(self, data: bytes) -> bytes:
        return blake3_keyed_mac(self.key, data, out_len=self.out_len)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
