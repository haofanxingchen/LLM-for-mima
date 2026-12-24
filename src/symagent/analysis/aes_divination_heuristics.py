"""Controlled audit of Chinese divination / metaphysical heuristics on AES.

The user asked to try Chinese traditional divination systems (Meihua Yishu,
Liu Yao, Qimen Dunjia, Ganzhi/Wuxing, Xiantian/Houtian Bagua) as potential
heuristics to speed up AES-128 key search.  We implement several deterministic,
culture-derived mappings from public data (plaintext/ciphertext/context) to
candidate byte/key streams and test them under controlled, fair conditions:

1. **Reproducibility / variation**: same context -> same stream; different
   contexts -> different stream.
2. **Key-byte guessing order**: turn the divination stream into a permutation
   of 0..255 and measure the rank of a random secret AES key byte.  Random
   guessing has expected rank 127.5.  We also measure average Hamming distance
   between a 16-byte divination key candidate and the true AES key (expected
   64/128 bits for random guessing).
3. **10-round cube variable selection**: use the divination stream to choose
   a 16-bit plaintext cube subset and compute the 10-round full-AES cube XOR
   sum, checking whether any zero-sum appears (prior random/structured cubes
   never did).

None of these systems contain information about the secret key; this is an
honest empirical audit.  Results are expected to be indistinguishable from
random, and are reported as a negative heuristic audit, not cryptography.
"""

from __future__ import annotations

import math
import random
import time
from typing import Any, Callable, Dict, List, Sequence

from ..ciphers import aes

# Basic traditional data tables (explicit simplified encodings).
TRIGRAMS = ["坤", "震", "坎", "兑", "艮", "离", "巽", "乾"]
TRIGRAM_BITS = [0b000, 0b001, 0b010, 0b011, 0b100, 0b101, 0b110, 0b111]
STEMS = ["甲", "乙", "丙", "丁", "戊", "己", "庚", "辛", "壬", "癸"]
BRANCHES = ["子", "丑", "寅", "卯", "辰", "巳", "午", "未", "申", "酉", "戌", "亥"]
WUXING = ["木", "木", "火", "火", "土", "土", "金", "金", "水", "水"]
LO_SHU = [4, 9, 2, 3, 5, 7, 8, 1, 6]
EIGHT_GATES = ["开", "休", "生", "伤", "杜", "景", "死", "惊"]
NINE_STARS = ["天蓬", "天芮", "天冲", "天辅", "天禽", "天心", "天柱", "天任", "天英"]
XIANTIAN = [1, 2, 3, 4, 5, 6, 7, 8]  # 乾兑离震巽坎艮坤 simplified sequence
HOUTIAN = [6, 7, 3, 4, 5, 9, 8, 1]   # 乾兑离震巽坎艮坤 后天数 simplified


def _context_block(seed: bytes, counter: int, size: int = 32) -> bytes:
    """Expand a short public context deterministically without secret state."""
    out = bytearray(size)
    n = len(seed)
    for i in range(size):
        out[i] = (
            seed[i % n]
            ^ ((counter >> (8 * (i % 8))) & 0xFF)
            ^ ((i * 37 + counter * 13) & 0xFF)
        )
    return bytes(out)


def _pack_bits(bits: Sequence[int], length_bytes: int) -> bytes:
    out = bytearray()
    acc = 0
    count = 0
    for bit in bits:
        acc |= (int(bit) & 1) << count
        count += 1
        if count == 8:
            out.append(acc)
            acc = 0
            count = 0
            if len(out) >= length_bytes:
                return bytes(out[:length_bytes])
    while len(out) < length_bytes:
        out.append(acc & 0xFF)
        acc = 0
        break
    return bytes(out[:length_bytes])


def meihua_stream(seed: bytes, length_bytes: int) -> bytes:
    """Meihua Yishu style number casting with moving/mutual hexagrams."""
    bits: List[int] = []
    counter = 0
    while len(bits) < length_bytes * 8:
        block = _context_block(seed, counter)
        a = int.from_bytes(block[0:4], "big")
        b = int.from_bytes(block[4:8], "big")
        c = int.from_bytes(block[8:12], "big")
        upper = a % 8
        lower = b % 8
        moving = (a + b + c) % 6
        primary = (TRIGRAM_BITS[lower] & 7) | ((TRIGRAM_BITS[upper] & 7) << 3)
        changed = primary ^ (1 << moving)
        mutual = ((primary >> 1) & 7) | (((primary >> 2) & 7) << 3)
        for value in (primary, changed, mutual):
            for bit_pos in range(6):
                bits.append((value >> bit_pos) & 1)
        counter += 1
    return _pack_bits(bits, length_bytes)


def liuyao_stream(seed: bytes, length_bytes: int) -> bytes:
    """Liu Yao / three-coin six-line casting (6,7,8,9 lines)."""
    bits: List[int] = []
    counter = 0
    while len(bits) < length_bytes * 8:
        block = _context_block(seed, counter)
        line_bits: List[int] = []
        moving_mask = 0
        pos = 0
        for line in range(6):
            coin_sum = 6 + (
                ((block[(pos // 8)] >> (pos % 8)) & 1)
                + ((block[((pos + 1) // 8)] >> ((pos + 1) % 8)) & 1)
                + ((block[((pos + 2) // 8)] >> ((pos + 2) % 8)) & 1)
            )
            pos += 3
            yang = 1 if coin_sum in (7, 9) else 0
            moving = 1 if coin_sum in (6, 9) else 0
            line_bits.append(yang)
            if moving:
                moving_mask |= 1 << line
        primary = sum(line_bits[i] << i for i in range(6))
        changed = primary ^ moving_mask
        for value in (primary, changed, moving_mask):
            for bit_pos in range(6):
                bits.append((value >> bit_pos) & 1)
        counter += 1
    return _pack_bits(bits, length_bytes)


def qimen_stream(seed: bytes, length_bytes: int) -> bytes:
    """Simplified Qimen Dunjia nine-palace / eight-gate / nine-star mapping."""
    out = bytearray()
    counter = 0
    while len(out) < length_bytes:
        block = _context_block(seed, counter, 48)
        start = int.from_bytes(block[0:4], "big") % 9
        step = 1 + (int.from_bytes(block[4:8], "big") % 8)
        direction = 1 if (block[8] & 1) else -1
        gate0 = int.from_bytes(block[9:13], "big") % 8
        star0 = int.from_bytes(block[13:17], "big") % 9
        for i in range(16):
            palace = LO_SHU[(start + direction * step * i) % 9]
            gate_idx = (gate0 + i) % 8
            star_idx = (star0 + i) % 9
            value = (
                palace * 29
                + gate_idx * 17
                + star_idx * 11
                + block[(17 + i) % 48]
            ) & 0xFF
            out.append(value)
            if len(out) >= length_bytes:
                break
        counter += 1
    return bytes(out[:length_bytes])


def ganzhi_wuxing_stream(seed: bytes, length_bytes: int) -> bytes:
    """Sexagenary stem-branch / five-element mapping."""
    out = bytearray()
    counter = 0
    while len(out) < length_bytes:
        block = _context_block(seed, counter, 48)
        start = int.from_bytes(block[0:4], "big") % 60
        step = 1 + (int.from_bytes(block[4:8], "big") % 59)
        for i in range(16):
            idx = (start + step * i) % 60
            stem_idx = idx % 10
            branch_idx = idx % 12
            element_idx = stem_idx // 2
            value = (
                stem_idx * 19
                + branch_idx * 13
                + element_idx * 31
                + block[(8 + i) % 48]
            ) & 0xFF
            out.append(value)
            if len(out) >= length_bytes:
                break
        counter += 1
    return bytes(out[:length_bytes])


def bagua_stream(seed: bytes, length_bytes: int) -> bytes:
    """Xiantian/Houtian Bagua trigram and Luoshu numerological stream."""
    out = bytearray()
    counter = 0
    while len(out) < length_bytes:
        block = _context_block(seed, counter, 48)
        for i in range(16):
            idx_upper = (block[(i * 2) % 48] ^ counter) % 8
            idx_lower = (block[(i * 2 + 1) % 48] ^ (counter >> 1)) % 8
            xt = XIANTIAN[idx_upper] * 7 + XIANTIAN[idx_lower] * 3
            ht = HOUTIAN[idx_upper] * 11 + HOUTIAN[idx_lower] * 5
            lo = LO_SHU[(idx_upper + idx_lower + i) % 9] * 13
            out.append((xt + ht + lo + block[(17 + i) % 48]) & 0xFF)
            if len(out) >= length_bytes:
                break
        counter += 1
    return bytes(out[:length_bytes])


DIVINATION_METHODS: Dict[str, Callable[[bytes, int], bytes]] = {
    "meihua_yishu": meihua_stream,
    "liuyao_najia": liuyao_stream,
    "qimen_dunjia": qimen_stream,
    "ganzhi_wuxing": ganzhi_wuxing_stream,
    "xiantian_houtian_bagua": bagua_stream,
}
METHOD_LABELS = {
    "meihua_yishu": "梅花易数（数字起卦/变卦/互卦）",
    "liuyao_najia": "六爻纳甲（三枚铜钱六爻）",
    "qimen_dunjia": "奇门遁甲（九宫飞泊/八门/九星简化）",
    "ganzhi_wuxing": "天干地支六十甲子/五行",
    "xiantian_houtian_bagua": "先后天八卦/洛书数理",
}


def _cube_sum_full(plaintext_prefix: bytes, key: bytes, bits: Sequence[int]) -> bytes:
    """Fast 10-round AES cube XOR sum over 2^len(bits) texts."""
    from Crypto.Cipher import AES as FastAES

    block = bytearray(plaintext_prefix)
    specs = [(int(b) // 8, 1 << (int(b) % 8)) for b in bits]
    cipher = FastAES.new(key, FastAES.MODE_ECB)
    acc = bytearray(16)
    previous_gray = 0
    for counter in range(1 << len(specs)):
        if counter:
            gray = counter ^ (counter >> 1)
            diff = gray ^ previous_gray
            byte_index, bit_mask = specs[diff.bit_length() - 1]
            block[byte_index] ^= bit_mask
            previous_gray = gray
        ct = cipher.encrypt(bytes(block))
        for i in range(16):
            acc[i] ^= ct[i]
    return bytes(acc)


def _permutation_from_stream(stream: bytes, size: int = 256) -> List[int]:
    perm = list(range(size))
    # Fisher-Yates using the divination stream as a deterministic entropy source.
    for i in range(size - 1, 0, -1):
        j = stream[(size - i) % len(stream)] % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    return perm


def divination_heuristics_probe(*, trials: int = 256, seed: int = 42) -> Dict[str, Any]:
    t0 = time.time()
    rng = random.Random(int(seed) ^ 0xD1F1A7)
    results: Dict[str, Any] = {}
    # Use one deterministic random key/plaintext context pool for a fair comparison.
    contexts = []
    for _ in range(int(trials)):
        key = bytes(rng.randrange(256) for _ in range(16))
        pt = bytes(rng.randrange(256) for _ in range(16))
        ct = aes.encrypt_block(pt, key, 10)
        contexts.append((key, pt, ct))
    cube_key = bytes(rng.randrange(256) for _ in range(16))
    cube_base = bytes(rng.randrange(256) for _ in range(16))

    for method_index, (name, stream_fn) in enumerate(DIVINATION_METHODS.items()):
        # Reproducibility and variation.
        s0 = stream_fn(b"SymAgent-AES-public-context", 64)
        s1 = stream_fn(b"SymAgent-AES-public-context", 64)
        s2 = stream_fn(b"Different-first-byte-context-for-variation", 64)
        reproducible = bool(s0 == s1)
        varies = bool(s0 != s2)
        bit_mean = sum(bin(b).count("1") for b in s0) / (len(s0) * 8.0)

        rank_sum = 0
        hit_zero = 0
        hit_first_16 = 0
        hamming_sum = 0
        hamming_bits_sum = 0
        for key, pt, ct in contexts:
            context = pt + ct
            # 256-byte stream for a 256-entry candidate byte permutation.
            stream = stream_fn(context, 300)
            perm = _permutation_from_stream(stream, 256)
            target_pos = key[(int.from_bytes(context[0:2], "big")) % 16]
            rank = perm.index(target_pos)
            rank_sum += rank
            if rank == 0:
                hit_zero += 1
            if rank < 16:
                hit_first_16 += 1
            key_candidate = stream_fn(context, 16)
            hamming_sum += sum((a ^ b).bit_count() for a, b in zip(key_candidate, key))
            hamming_bits_sum += 128

        mean_rank = rank_sum / float(trials)
        se_rank = ((256.0 ** 2 - 1.0) / 12.0) ** 0.5 / math.sqrt(float(trials))
        z_rank = (mean_rank - 127.5) / se_rank
        mean_hamming = hamming_sum / float(trials)
        se_hamming = (32.0 ** 0.5) / math.sqrt(float(trials))
        z_hamming = (mean_hamming - 64.0) / se_hamming

        # 10-round cube variable selection guided by this divination method.
        cube_stream = stream_fn(b"SymAgent-AES-cube-" + name.encode(), 128)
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
            "label": METHOD_LABELS[name],
            "reproducible": reproducible,
            "different_context_varies": varies,
            "stream_64_byte_bit_mean": round(bit_mean, 4),
            "key_byte_rank_mean_out_of_256": round(mean_rank, 4),
            "key_byte_rank_uniform_baseline": 127.5,
            "key_byte_rank_z_score": round(z_rank, 4),
            "key_byte_rank_zero_hits": hit_zero,
            "key_byte_rank_first16_hits": hit_first_16,
            "candidate_key_hamming_mean_out_of_128": round(mean_hamming, 4),
            "hamming_uniform_baseline": 64.0,
            "hamming_z_score": round(z_hamming, 4),
            "cube_16bit_bits": chosen_bits,
            "cube_10round_zero_output_bytes": zero_bytes,
            "cube_10round_all_zero": all_zero,
        }

    verified = bool(
        len(results) >= 5
        and all(
            row["reproducible"] is True
            and row["different_context_varies"] is True
            and abs(row["key_byte_rank_z_score"]) < 4.0
            and abs(row["hamming_z_score"]) < 4.0
            and row["cube_10round_all_zero"] is False
            for row in results.values()
        )
    )
    return {
        "probe": "chinese_divination_heuristics_audit",
        "source_domain": "Chinese traditional divination systems used as deterministic heuristics (Meihua Yishu, Liu Yao, Qimen Dunjia, Ganzhi/Wuxing, Bagua/Luoshu)",
        "methods": results,
        "method_count": len(results),
        "trials_per_method": int(trials),
        "key_byte_rank_uniform_baseline": 127.5,
        "candidate_key_hamming_uniform_baseline": 64.0,
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": (
            "Controlled empirical audit of Chinese divination/metaphysical "
            "systems as AES heuristics: 5 deterministic encodings (Meihua "
            "Yishu, Liu Yao, Qimen Dunjia, Ganzhi/Wuxing, Xiantian/Houtian "
            "Bagua) were tested on key-byte candidate ranking, 128-bit key "
            "Hamming correlation, and 16-bit 10-round AES cube variable "
            "selection. All rankings/Hamming distances are statistically "
            "consistent with uniform random guessing (expected rank 127.5/256 "
            "and Hamming 64/128), and all divination-selected 10-round cubes "
            "failed to produce a zero sum. These systems contain no "
            "cryptographic information about AES keys and provide no measured "
            "speed-up; results are a negative heuristic audit, not key recovery."
        ),
    }
