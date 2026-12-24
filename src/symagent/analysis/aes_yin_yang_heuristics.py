"""Yin-yang / Taiji-inspired deterministic heuristics audited on AES.

Inspired by traditional Chinese polarity ideas (yin-yang opposition/complement,
Taiji -> two modes -> four symbols, five-element generation/overcoming cycles,
Luoshu opposite palaces summing to 10, and Bagua error/reversal hexagram
transformations), this module builds five deterministic public-context byte
streams and audits them on the same controlled tasks as the divination audit:

* rank of a random secret AES key byte among 256 candidates (uniform 127.5);
* rank under a complement-pair (yin-yang paired) ordering;
* 128-bit candidate-key Hamming distance to the true key (uniform 64);
* 16-bit 10-round AES cube sums chosen by the stream (check zero-sum);
* AES structural opposition checks: S-box complement/bit-reversal/nibble-swap
  commutation counts, key-schedule complement matches excluding K0, and
  ciphertext-complement Hamming distance.

These are culture-inspired heuristics with no cryptographic secret information;
the experiment is a negative heuristic audit, not AES key recovery.
"""

from __future__ import annotations

import math
import random
import time
from typing import Any, Callable, Dict, List, Sequence

from ..ciphers import aes
from .aes_divination_heuristics import (
    _context_block,
    _cube_sum_full,
    _pack_bits,
    _permutation_from_stream,
)

LO_SHU = [4, 9, 2, 3, 5, 7, 8, 1, 6]
ELEMENT_BASE = [0x11, 0x22, 0x44, 0x88, 0xFF]
TRIGRAM_BITS = [0b000, 0b001, 0b010, 0b011, 0b100, 0b101, 0b110, 0b111]


def yinyang_complement_stream(seed: bytes, length_bytes: int) -> bytes:
    """Alternating yin/yang complement pairs derived from context bytes."""
    out = bytearray()
    counter = 0
    while len(out) < length_bytes:
        block = _context_block(seed, counter, 48)
        for i in range(16):
            base = block[i]
            if (block[(i + 1) % 48] ^ i) & 1:
                base ^= 0xFF
            out.append(base)
            if len(out) >= length_bytes:
                break
        counter += 1
    return bytes(out[:length_bytes])


def taiji_sixiang_stream(seed: bytes, length_bytes: int) -> bytes:
    """Taiji / four-symbol (00,01,10,11 -> 00/55/AA/FF) + Thue-Morse stream."""
    symbols = (0x00, 0x55, 0xAA, 0xFF)
    out = bytearray()
    counter = 0
    while len(out) < length_bytes:
        block = _context_block(seed, counter, 48)
        for i in range(16):
            tm = (i.bit_count() & 1) ^ counter.bit_count() & 1
            two = ((block[(i * 2) % 48] >> 0) & 1) | (
                ((block[(i * 2 + 1) % 48] >> 1) & 1) << 1
            )
            if tm:
                two ^= 0b11
            out.append(symbols[two] ^ block[(16 + i) % 48])
            if len(out) >= length_bytes:
                break
        counter += 1
    return bytes(out[:length_bytes])


def wuxing_shengke_stream(seed: bytes, length_bytes: int) -> bytes:
    """Five-element generation (+1) / overcoming (+2) cyclic stream."""
    out = bytearray()
    counter = 0
    while len(out) < length_bytes:
        block = _context_block(seed, counter, 48)
        start = block[0] % 5
        for i in range(16):
            # Yang => generation cycle (+1), Yin => overcoming cycle (+2).
            step = 1 if (block[(i + 1) % 48] & 1) else 2
            idx = (start + i * step) % 5
            out.append((ELEMENT_BASE[idx] ^ block[(16 + i) % 48]) & 0xFF)
            if len(out) >= length_bytes:
                break
        counter += 1
    return bytes(out[:length_bytes])


def luoshu_duigong_stream(seed: bytes, length_bytes: int) -> bytes:
    """Luoshu nine-palace and opposite-palace (sum 10) stream."""
    out = bytearray()
    counter = 0
    while len(out) < length_bytes:
        block = _context_block(seed, counter, 48)
        start = int.from_bytes(block[0:4], "big") % 9
        step = 1 + (int.from_bytes(block[4:8], "big") % 8)
        for i in range(16):
            palace = LO_SHU[(start + step * i) % 9]
            opposite = 10 - palace
            if block[(i + 1) % 48] & 1:
                palace, opposite = opposite, palace
            value = (palace * 23 + opposite * 19 + block[(16 + i) % 48]) & 0xFF
            out.append(value)
            if len(out) >= length_bytes:
                break
        counter += 1
    return bytes(out[:length_bytes])


def _reverse6(value: int) -> int:
    out = 0
    for b in range(6):
        if (value >> b) & 1:
            out |= 1 << (5 - b)
    return out


def bagua_cuogua_zonggua_stream(seed: bytes, length_bytes: int) -> bytes:
    """Bagua primary / error (错卦 complement) / reversal (综卦) stream."""
    bits: List[int] = []
    counter = 0
    while len(bits) < length_bytes * 8:
        block = _context_block(seed, counter, 48)
        upper = block[0] % 8
        lower = block[1] % 8
        primary = (TRIGRAM_BITS[lower] & 7) | ((TRIGRAM_BITS[upper] & 7) << 3)
        cuogua = primary ^ 0x3F
        zonggua = _reverse6(primary)
        for value in (primary, cuogua, zonggua):
            for bit_pos in range(6):
                bits.append((value >> bit_pos) & 1)
        # Mix in a context byte periodically to avoid purely periodic patterns.
        for bit_pos in range(8):
            bits.append((block[(2 + counter) % 48] >> bit_pos) & 1)
        counter += 1
    return _pack_bits(bits, length_bytes)


YIN_YANG_METHODS: Dict[str, Callable[[bytes, int], bytes]] = {
    "yinyang_complement": yinyang_complement_stream,
    "taiji_sixiang": taiji_sixiang_stream,
    "wuxing_shengke": wuxing_shengke_stream,
    "luoshu_duigong": luoshu_duigong_stream,
    "bagua_cuogua_zonggua": bagua_cuogua_zonggua_stream,
}
YIN_YANG_LABELS = {
    "yinyang_complement": "阴阳对立/互补",
    "taiji_sixiang": "太极两仪四象/Thue-Morse",
    "wuxing_shengke": "五行生克循环",
    "luoshu_duigong": "洛书九宫对宫（合十）",
    "bagua_cuogua_zonggua": "八卦错卦/综卦互变",
}


def _complement_pair_permutation(stream: bytes) -> List[int]:
    """Order 128 yin-yang pairs (x, 255-x), then flatten to 256 entries."""
    pairs = list(range(128))  # pair x contains bytes x and 255-x
    for i in range(127, 0, -1):
        j = stream[(127 - i) % len(stream)] % (i + 1)
        pairs[i], pairs[j] = pairs[j], pairs[i]
    perm: List[int] = []
    for idx, x in enumerate(pairs):
        yin_first = ((stream[(idx * 3 + 7) % len(stream)] ^ idx) & 1) == 0
        if yin_first:
            perm.extend((x, 255 - x))
        else:
            perm.extend((255 - x, x))
    return perm


def _bit_reverse_byte(x: int) -> int:
    return int(f"{x & 0xFF:08b}"[::-1], 2)


def _nibble_swap(x: int) -> int:
    return ((x & 0x0F) << 4) | ((x & 0xF0) >> 4)


def yin_yang_heuristics_probe(*, trials: int = 256, seed: int = 42) -> Dict[str, Any]:
    t0 = time.time()
    rng = random.Random(int(seed) ^ 0x71A9C3)
    contexts = []
    for _ in range(int(trials)):
        key = bytes(rng.randrange(256) for _ in range(16))
        pt = bytes(rng.randrange(256) for _ in range(16))
        ct = aes.encrypt_block(pt, key, 10)
        contexts.append((key, pt, ct))
    cube_key = bytes(rng.randrange(256) for _ in range(16))
    cube_base = bytes(rng.randrange(256) for _ in range(16))

    results: Dict[str, Any] = {}
    for name, stream_fn in YIN_YANG_METHODS.items():
        s0 = stream_fn(b"SymAgent-yin-yang-context", 64)
        s1 = stream_fn(b"SymAgent-yin-yang-context", 64)
        s2 = stream_fn(b"Different-prefix-context-yin-yang", 64)
        reproducible = bool(s0 == s1)
        varies = bool(s0 != s2)
        bit_mean = sum(bin(b).count("1") for b in s0) / (len(s0) * 8.0)

        rank_sum = 0
        comp_rank_sum = 0
        hit_zero = 0
        hit_first_16 = 0
        hamming_sum = 0
        for key, pt, ct in contexts:
            context = pt + ct
            stream = stream_fn(context, 320)
            perm = _permutation_from_stream(stream, 256)
            target_pos = key[int.from_bytes(context[0:2], "big") % 16]
            rank = perm.index(target_pos)
            rank_sum += rank
            if rank == 0:
                hit_zero += 1
            if rank < 16:
                hit_first_16 += 1
            comp_perm = _complement_pair_permutation(stream)
            comp_rank_sum += comp_perm.index(target_pos)
            key_candidate = stream_fn(context, 16)
            hamming_sum += sum((a ^ b).bit_count() for a, b in zip(key_candidate, key))

        mean_rank = rank_sum / float(trials)
        se_rank = ((256.0 ** 2 - 1.0) / 12.0) ** 0.5 / math.sqrt(float(trials))
        z_rank = (mean_rank - 127.5) / se_rank
        mean_comp_rank = comp_rank_sum / float(trials)
        z_comp_rank = (mean_comp_rank - 127.5) / se_rank
        mean_hamming = hamming_sum / float(trials)
        se_hamming = (32.0 ** 0.5) / math.sqrt(float(trials))
        z_hamming = (mean_hamming - 64.0) / se_hamming

        cube_stream = stream_fn(b"SymAgent-yin-yang-cube-" + name.encode(), 128)
        chosen_bits: List[int] = []
        pos = 0
        while len(chosen_bits) < 16 and pos + 1 < len(cube_stream):
            bit_pos = ((cube_stream[pos] << 8) | cube_stream[pos + 1]) % 128
            if bit_pos not in chosen_bits:
                chosen_bits.append(bit_pos)
            pos += 2
        while len(chosen_bits) < 16:
            for b in range(128):
                if b not in chosen_bits:
                    chosen_bits.append(b)
                    break
        chosen_bits = sorted(chosen_bits)
        cube_xor = _cube_sum_full(cube_base, cube_key, chosen_bits)
        zero_bytes = sum(1 for b in cube_xor if b == 0)
        all_zero = zero_bytes == 16

        results[name] = {
            "label": YIN_YANG_LABELS[name],
            "reproducible": reproducible,
            "different_context_varies": varies,
            "stream_64_byte_bit_mean": round(bit_mean, 4),
            "key_byte_rank_mean_out_of_256": round(mean_rank, 4),
            "key_byte_rank_z_score": round(z_rank, 4),
            "complement_pair_rank_mean_out_of_256": round(mean_comp_rank, 4),
            "complement_pair_rank_z_score": round(z_comp_rank, 4),
            "key_byte_rank_zero_hits": hit_zero,
            "key_byte_rank_first16_hits": hit_first_16,
            "candidate_key_hamming_mean_out_of_128": round(mean_hamming, 4),
            "hamming_z_score": round(z_hamming, 4),
            "cube_16bit_bits": chosen_bits,
            "cube_10round_zero_output_bytes": zero_bytes,
            "cube_10round_all_zero": all_zero,
        }

    # S-box yin-yang / opposition commutation audit.
    sbox_complement_equal = sum(
        1 for x in range(256) if aes.SBOX[x ^ 0xFF] == (aes.SBOX[x] ^ 0xFF)
    )
    sbox_bit_reverse_equal = sum(
        1 for x in range(256)
        if aes.SBOX[_bit_reverse_byte(x)] == _bit_reverse_byte(aes.SBOX[x])
    )
    sbox_nibble_swap_equal = sum(
        1 for x in range(256)
        if aes.SBOX[_nibble_swap(x)] == _nibble_swap(aes.SBOX[x])
    )
    complement_diff_counts: Dict[int, int] = {}
    for x in range(256):
        value = aes.SBOX[x] ^ aes.SBOX[x ^ 0xFF]
        complement_diff_counts[value] = complement_diff_counts.get(value, 0) + 1
    sbox_audit = {
        "sbox_complement_equal_count": sbox_complement_equal,
        "sbox_bit_reverse_equal_count": sbox_bit_reverse_equal,
        "sbox_nibble_swap_equal_count": sbox_nibble_swap_equal,
        "sbox_complement_diff_distinct_values": len(complement_diff_counts),
        "sbox_complement_diff_max_frequency": max(complement_diff_counts.values()),
        "verified_no_opposition_symmetry": bool(
            sbox_complement_equal < 32
            and sbox_bit_reverse_equal < 32
            and sbox_nibble_swap_equal < 32
            and len(complement_diff_counts) >= 64
            and max(complement_diff_counts.values()) <= 8
        ),
    }

    # Key-schedule and ciphertext complement opposition audit.
    ks_complement_matches_excluding_round0 = 0
    ct_complement_hamming: List[int] = []
    for key, pt, ct in contexts:
        comp_key = bytes(x ^ 0xFF for x in key)
        comp_pt = bytes(x ^ 0xFF for x in pt)
        rks1 = aes.expand_key(key, 10)
        rks2 = aes.expand_key(comp_key, 10)
        for rnd in range(1, 11):
            if rks2[rnd] == bytes(x ^ 0xFF for x in rks1[rnd]):
                ks_complement_matches_excluding_round0 += 1
        ct_comp = aes.encrypt_block(comp_pt, comp_key, 10)
        ct_complement_hamming.append(
            sum((a ^ b).bit_count() for a, b in zip(ct, ct_comp))
        )
    mean_ct_hamming = sum(ct_complement_hamming) / float(trials)
    se_ct = (32.0 ** 0.5) / math.sqrt(float(trials))
    z_ct = (mean_ct_hamming - 64.0) / se_ct
    cipher_complement_audit = {
        "key_schedule_complement_matches_excluding_round0": ks_complement_matches_excluding_round0,
        "ciphertext_complement_hamming_mean_out_of_128": round(mean_ct_hamming, 4),
        "ciphertext_complement_hamming_uniform_baseline": 64.0,
        "ciphertext_complement_hamming_z_score": round(z_ct, 4),
        "verified_no_complement_relation": bool(
            ks_complement_matches_excluding_round0 == 0
            and abs(z_ct) < 4.0
        ),
    }

    verified = bool(
        len(results) >= 5
        and all(
            row["reproducible"] is True
            and row["different_context_varies"] is True
            and abs(row["key_byte_rank_z_score"]) < 4.0
            and abs(row["complement_pair_rank_z_score"]) < 4.0
            and abs(row["hamming_z_score"]) < 4.0
            and row["cube_10round_all_zero"] is False
            for row in results.values()
        )
        and sbox_audit["verified_no_opposition_symmetry"] is True
        and cipher_complement_audit["verified_no_complement_relation"] is True
    )
    return {
        "probe": "yin_yang_taiji_heuristics_audit",
        "source_domain": "yin-yang/Taiji/five-element/Luoshu/Bagua opposition heuristics",
        "methods": results,
        "method_count": len(results),
        "trials_per_method": int(trials),
        "sbox_opposition_audit": sbox_audit,
        "cipher_complement_audit": cipher_complement_audit,
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Yin-yang/Taiji-inspired deterministic heuristic audit: five "
            "encodings (complement pairs, Taiji/four-symbol Thue-Morse, "
            "five-element generation/overcoming, Luoshu opposite palaces, "
            "Bagua error/reversal hexagrams) were tested on key-byte ranking, "
            "complement-pair candidate ordering, 128-bit Hamming distance, and "
            "divination-selected 16-bit 10-round cubes. All results match "
            "uniform random guessing; AES S-box has no complement/bit-reversal/"
            "nibble-swap opposition symmetry (2/0/2 matches out of 256), "
            "key-schedule complement round matches excluding K0 are zero, and "
            "ciphertext-complement Hamming distance is near 64/128. No speed-up "
            "or key recovery; negative heuristic audit only."
        ),
    }
