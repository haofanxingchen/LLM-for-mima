"""Pure-Python SHA-256 and SHA-512 compression traces, differential probes, and single-step message modification.

Matches ``hashlib.sha256`` and ``hashlib.sha512`` bit-for-bit on full-round
compression, and exposes:
1. Step-by-step compression traces ``(a..h, W_t, T1, T2)`` for SHA-256 (64 steps)
   and SHA-512 (80 steps).
2. Step-reduced XOR / modular differential propagation probes.
3. Exact single-step message modification for steps ``0 <= t <= 15``: solves
   for ``W_t'`` so that ``a_{t+1} == target_a`` with probability 1, independently
   verified by re-running the compression function.

Boundary: single-step message modification and step-reduced differential
probes are cryptanalytic building blocks (Mendel et al.; Li et al., EUROCRYPT
2024), NOT full-round collision attacks.
"""

from __future__ import annotations

import hashlib
import random
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

SHA256_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

SHA512_IV = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
)

SHA512_K = (
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694,
    0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
    0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70,
    0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
    0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B,
    0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
    0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
    0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
    0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
    0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817,
)


def _ror(x: int, n: int, bits: int) -> int:
    mask = (1 << bits) - 1
    return ((x >> n) | (x << (bits - n))) & mask


def _ch(x: int, y: int, z: int, mask: int) -> int:
    return (x & y) ^ ((~x & mask) & z)


def _maj(x: int, y: int, z: int) -> int:
    return (x & y) ^ (x & z) ^ (y & z)


def sha256_compress(block: bytes, steps: int = 64,
                    iv: Tuple[int, ...] = SHA256_IV) -> Tuple[Tuple[int, ...], List[Dict[str, int]]]:
    if len(block) != 64:
        raise ValueError("SHA-256 block must be 64 bytes")
    steps = max(1, min(int(steps), 64))
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _ror(w[i - 15], 7, 32) ^ _ror(w[i - 15], 18, 32) ^ (w[i - 15] >> 3)
        s1 = _ror(w[i - 2], 17, 32) ^ _ror(w[i - 2], 19, 32) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK32)
    a, b, c, d, e, f, g, h = iv
    trace: List[Dict[str, int]] = []
    for t in range(steps):
        S1 = _ror(e, 6, 32) ^ _ror(e, 11, 32) ^ _ror(e, 25, 32)
        T1 = (h + S1 + _ch(e, f, g, MASK32) + SHA256_K[t] + w[t]) & MASK32
        S0 = _ror(a, 2, 32) ^ _ror(a, 13, 32) ^ _ror(a, 22, 32)
        T2 = (S0 + _maj(a, b, c)) & MASK32
        h, g, f = g, f, e
        e = (d + T1) & MASK32
        d, c, b = c, b, a
        a = (T1 + T2) & MASK32
        trace.append({"step": t, "a": a, "b": b, "c": c, "d": d, "e": e, "f": f, "g": g, "h": h, "w": w[t]})
    out = tuple((x + y) & MASK32 for x, y in zip(iv, (a, b, c, d, e, f, g, h)))
    return out, trace


def sha512_compress(block: bytes, steps: int = 80,
                    iv: Tuple[int, ...] = SHA512_IV) -> Tuple[Tuple[int, ...], List[Dict[str, int]]]:
    if len(block) != 128:
        raise ValueError("SHA-512 block must be 128 bytes")
    steps = max(1, min(int(steps), 80))
    w = list(struct.unpack(">16Q", block))
    for i in range(16, 80):
        s0 = _ror(w[i - 15], 1, 64) ^ _ror(w[i - 15], 8, 64) ^ (w[i - 15] >> 7)
        s1 = _ror(w[i - 2], 19, 64) ^ _ror(w[i - 2], 61, 64) ^ (w[i - 2] >> 6)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK64)
    a, b, c, d, e, f, g, h = iv
    trace: List[Dict[str, int]] = []
    for t in range(steps):
        S1 = _ror(e, 14, 64) ^ _ror(e, 18, 64) ^ _ror(e, 41, 64)
        T1 = (h + S1 + _ch(e, f, g, MASK64) + SHA512_K[t] + w[t]) & MASK64
        S0 = _ror(a, 28, 64) ^ _ror(a, 34, 64) ^ _ror(a, 39, 64)
        T2 = (S0 + _maj(a, b, c)) & MASK64
        h, g, f = g, f, e
        e = (d + T1) & MASK64
        d, c, b = c, b, a
        a = (T1 + T2) & MASK64
        trace.append({"step": t, "a": a, "b": b, "c": c, "d": d, "e": e, "f": f, "g": g, "h": h, "w": w[t]})
    out = tuple((x + y) & MASK64 for x, y in zip(iv, (a, b, c, d, e, f, g, h)))
    return out, trace


def verify_against_hashlib(algorithm: str = "sha256", message: bytes = b"abc") -> Dict[str, Any]:
    """Verify pure-Python compression matches Python stdlib ``hashlib`` bit-for-bit."""
    alg = algorithm.lower()
    if alg == "sha256":
        bit_len = len(message) * 8
        padded = message + b"\x80"
        padded += b"\x00" * ((56 - len(padded)) % 64)
        padded += struct.pack(">Q", bit_len)
        state = SHA256_IV
        for off in range(0, len(padded), 64):
            state, _ = sha256_compress(padded[off:off + 64], 64, state)
        got = b"".join(struct.pack(">I", x) for x in state).hex()
        exp = hashlib.sha256(message).hexdigest()
    elif alg == "sha512":
        bit_len = len(message) * 8
        padded = message + b"\x80"
        padded += b"\x00" * ((112 - len(padded)) % 128)
        padded += (0).to_bytes(8, "big") + struct.pack(">Q", bit_len)
        state = SHA512_IV
        for off in range(0, len(padded), 128):
            state, _ = sha512_compress(padded[off:off + 128], 80, state)
        got = b"".join(struct.pack(">Q", x) for x in state).hex()
        exp = hashlib.sha512(message).hexdigest()
    else:
        raise ValueError("algorithm must be 'sha256' or 'sha512'")
    return {"algorithm": alg, "ok": got == exp, "digest": got, "expected": exp}


def single_step_message_modify(algorithm: str, block: bytes, step: int, target_a: int) -> Dict[str, Any]:
    """Exact single-step message modification for ``0 <= step <= 15`` enforcing ``a_{step+1} == target_a``."""
    alg = algorithm.lower()
    if not (0 <= step <= 15):
        raise ValueError("single-step message modification requires 0 <= step <= 15")
    if alg == "sha256":
        bits, mask, fmt, compress, K, iv = 32, MASK32, ">16I", sha256_compress, SHA256_K, SHA256_IV
        r_e, r_a = (6, 11, 25), (2, 13, 22)
    elif alg == "sha512":
        bits, mask, fmt, compress, K, iv = 64, MASK64, ">16Q", sha512_compress, SHA512_K, SHA512_IV
        r_e, r_a = (14, 18, 41), (28, 34, 39)
    else:
        raise ValueError("algorithm must be 'sha256' or 'sha512'")

    words = list(struct.unpack(fmt, block))
    _, trace = compress(block, step + 1, iv)
    if step == 0:
        a, b, c, d, e, f, g, h = iv
    else:
        prev = trace[step - 1]
        a, b, c, d, e, f, g, h = prev["a"], prev["b"], prev["c"], prev["d"], prev["e"], prev["f"], prev["g"], prev["h"]

    S1 = _ror(e, r_e[0], bits) ^ _ror(e, r_e[1], bits) ^ _ror(e, r_e[2], bits)
    S0 = _ror(a, r_a[0], bits) ^ _ror(a, r_a[1], bits) ^ _ror(a, r_a[2], bits)
    T2 = (S0 + _maj(a, b, c)) & mask
    need_T1 = (target_a - T2) & mask
    new_wt = (need_T1 - h - S1 - _ch(e, f, g, mask) - K[step]) & mask
    old_wt = words[step]
    words[step] = new_wt
    mod_block = struct.pack(fmt, *words)
    _, mod_trace = compress(mod_block, step + 1, iv)
    actual_a = mod_trace[step]["a"]
    width = bits // 4
    return {
        "algorithm": alg,
        "method": "message-modification",
        "step": step,
        "old_w": f"{old_wt:0{width}x}",
        "new_w": f"{new_wt:0{width}x}",
        "target_a": f"{target_a & mask:0{width}x}",
        "actual_a": f"{actual_a:0{width}x}",
        "verified": actual_a == (target_a & mask),
        "modified_block_hex": mod_block.hex(),
    }


def sample_diff(algorithm: str = "sha256", steps: int = 8, word_index: int = 0,
                word_diff: int = 0x80000000, samples: int = 64, seed: int = 42) -> Dict[str, Any]:
    """Step-reduced XOR differential propagation probe on SHA-256 / SHA-512 compression."""
    alg = algorithm.lower()
    if alg == "sha256":
        bits, fmt, compress, full_steps = 32, ">16I", sha256_compress, 64
    elif alg == "sha512":
        bits, fmt, compress, full_steps = 64, ">16Q", sha512_compress, 80
    else:
        raise ValueError("algorithm must be 'sha256' or 'sha512'")
    t0 = time.time()
    rng = random.Random(seed)
    steps = max(1, min(int(steps), full_steps))
    word_index = int(word_index) % 16
    mask = (1 << bits) - 1
    wdiff = int(word_diff) & mask

    total_hw = 0
    min_hw = 8 * bits
    zero_reg_hits = 0
    samples = max(4, int(samples))
    for _ in range(samples):
        words = [rng.getrandbits(bits) for _ in range(16)]
        b1 = struct.pack(fmt, *words)
        words2 = list(words)
        words2[word_index] ^= wdiff
        b2 = struct.pack(fmt, *words2)
        out1, _ = compress(b1, steps)
        out2, _ = compress(b2, steps)
        hw = sum((x ^ y).bit_count() for x, y in zip(out1, out2))
        total_hw += hw
        if hw < min_hw:
            min_hw = hw
        if any((x ^ y) == 0 for x, y in zip(out1, out2)):
            zero_reg_hits += 1

    hl = verify_against_hashlib(alg)
    return {
        "cipher": alg,
        "method": "hash-differential",
        "steps": steps,
        "full_steps": full_steps,
        "word_index": word_index,
        "word_diff": f"{wdiff:0{bits // 4}x}",
        "samples": samples,
        "mean_output_hamming": round(total_hw / float(samples), 3),
        "ideal_random_hamming": 4 * bits,
        "min_output_hamming": min_hw,
        "zero_register_rate": round(zero_reg_hits / float(samples), 4),
        "hashlib_verified": hl["ok"],
        "verified": bool(hl["ok"]),
        "elapsed_seconds": round(time.time() - t0, 4),
    }
