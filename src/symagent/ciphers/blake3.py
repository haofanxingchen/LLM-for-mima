"""Reference implementation of the BLAKE3 cryptographic hash function.

Follows the official BLAKE3 specification (O'Connor, Aumasson, Neves,
Wilcox-O'Hearn, 2020) including single-chunk and multi-chunk Merkle tree
hashing, plus a round-reduced compression helper for ARX differential and
avalanche cryptanalysis.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Sequence, Tuple

IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3
BLOCK_LEN = 64
CHUNK_LEN = 1024
MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & MASK32)) & MASK32


def _g(state: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state: List[int], m: List[int]) -> None:
    # Column step
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    # Diagonal step
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def compress_rounds(
    chaining_value: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
    *,
    rounds: int = 7,
) -> List[int]:
    """Run ``rounds`` (1..7) of the BLAKE3 compression function and return the 16-word output."""
    state = [
        chaining_value[0], chaining_value[1], chaining_value[2], chaining_value[3],
        chaining_value[4], chaining_value[5], chaining_value[6], chaining_value[7],
        IV[0], IV[1], IV[2], IV[3],
        counter & MASK32, (counter >> 32) & MASK32, block_len & MASK32, flags & MASK32,
    ]
    m = list(block_words)
    for r in range(rounds):
        _round(state, m)
        if r + 1 < rounds:
            m = [m[idx] for idx in MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= chaining_value[i]
    return state


def _words_from_le(block: bytes) -> List[int]:
    padded = block + b"\x00" * (BLOCK_LEN - len(block))
    return list(struct.unpack("<16I", padded))


def _first_8(words: List[int]) -> Tuple[int, ...]:
    return tuple(words[:8])


def _output_bytes(cv: Tuple[int, ...], block_words: List[int], counter: int,
                  block_len: int, flags: int, out_len: int = 32) -> bytes:
    out = bytearray()
    out_block_counter = 0
    while len(out) < out_len:
        words = compress_rounds(cv, block_words, out_block_counter, block_len, flags | ROOT, rounds=7)
        out.extend(struct.pack("<16I", *words))
        out_block_counter += 1
    return bytes(out[:out_len])


def blake3_digest(data: bytes, out_len: int = 32) -> bytes:
    """Compute the official BLAKE3 digest of ``data`` (default 32 bytes / 256 bits)."""
    cv_stack: List[Tuple[int, ...]] = []
    chunk_counter = 0
    pos = 0
    total_len = len(data)

    def _chunk_output(chunk: bytes, counter: int) -> Tuple[Tuple[int, ...], List[int], int, int, int]:
        cv = IV
        if len(chunk) == 0:
            return cv, [0] * 16, counter, 0, CHUNK_START | CHUNK_END
        offset = 0
        blocks_compressed = 0
        while len(chunk) - offset > BLOCK_LEN:
            blk = chunk[offset:offset + BLOCK_LEN]
            flags = CHUNK_START if blocks_compressed == 0 else 0
            cv = _first_8(compress_rounds(cv, _words_from_le(blk), counter, BLOCK_LEN, flags, rounds=7))
            offset += BLOCK_LEN
            blocks_compressed += 1
        rem = chunk[offset:]
        flags = CHUNK_END | (CHUNK_START if blocks_compressed == 0 else 0)
        return cv, _words_from_le(rem), counter, len(rem), flags

    def _parent_cv(left_cv: Tuple[int, ...], right_cv: Tuple[int, ...]) -> Tuple[int, ...]:
        words = list(left_cv) + list(right_cv)
        return _first_8(compress_rounds(IV, words, 0, BLOCK_LEN, PARENT, rounds=7))

    # Process all complete chunks before the final chunk
    while total_len - pos > CHUNK_LEN:
        chunk = data[pos:pos + CHUNK_LEN]
        cv, bw, ctr, blen, flg = _chunk_output(chunk, chunk_counter)
        new_cv = _first_8(compress_rounds(cv, bw, ctr, blen, flg, rounds=7))
        chunk_counter += 1
        total_chunks = chunk_counter
        while (total_chunks & 1) == 0:
            new_cv = _parent_cv(cv_stack.pop(), new_cv)
            total_chunks >>= 1
        cv_stack.append(new_cv)
        pos += CHUNK_LEN

    # Final chunk
    final_chunk = data[pos:]
    out_cv, out_bw, out_ctr, out_blen, out_flg = _chunk_output(final_chunk, chunk_counter)
    if not cv_stack:
        return _output_bytes(out_cv, out_bw, out_ctr, out_blen, out_flg, out_len=out_len)

    cur_cv = _first_8(compress_rounds(out_cv, out_bw, out_ctr, out_blen, out_flg, rounds=7))
    while len(cv_stack) > 1:
        cur_cv = _parent_cv(cv_stack.pop(), cur_cv)
    parent_words = list(cv_stack.pop()) + list(cur_cv)
    return _output_bytes(IV, parent_words, 0, BLOCK_LEN, PARENT, out_len=out_len)


class Blake3Hash:
    """Adapter exposing ``digest`` / ``digest_hex`` for ``symagent verify``."""

    key_bytes = 0
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"",
                 variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "BLAKE3-256"
        self.out_len = 64 if "512" in self.variant else 32

    def digest(self, data: bytes) -> bytes:
        return blake3_digest(data, out_len=self.out_len)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
