"""Statistical distinguisher evaluation.

Model-level verification (DDT/LAT/pLayer) proves that a trail is internally
consistent.  It does **not** prove that the trail is observable on the real
cipher.  This module closes that gap with a fresh-key, held-out statistical
test for differential and linear distinguishers.

The design is deliberately conservative:

* a candidate is only "confirmed" when two independent halves of the data
  (with different keys) both show the same signal;
* zero-hit experiments are reported as inconclusive/upper bounds rather than
  as evidence of a distinguisher;
* the random baseline and the data complexity are always recorded.

It is not a replacement for a full security game (TKR/IND-CPA), but it is a
cheap, reproducible gate between "solver says so" and "the cipher behaves
differently from random".
"""

from __future__ import annotations

import math
import random
import secrets
from typing import Any, Dict, Optional, Tuple

from .ciphers import create_cipher
from .ciphers.present import PresentCipher
from .ciphers.gift import GiftCipher
from .ciphers.speck import SpeckCipher, parse_variant as parse_speck_variant
from .ciphers.simon import SimonCipher, parse_variant as parse_simon_variant

DEFAULT_SAMPLES = 20000
MAX_SAMPLES = 2_000_000

# Default key sizes for reduced-round targets.  Full-round ciphers are also
# accepted when the caller supplies a key; the map only covers the common case.
_KEY_BYTES = {
    "present": 10,
    "gift": 16,
    "speck": 8,
    "simon": 8,
    "aes": 16,
    "des": 8,
    "sm4": 16,
    "rectangle": 10,
    "twine": 10,
    "lea": 16,
    "hight": 16,
    "cham": 16,
    "tea": 16,
    "xtea": 16,
    "sparx": 16,
    "craft": 16,
    "led": 16,
    "midori": 16,
    "prince": 16,
    "piccolo": 10,
    "camellia": 16,
    "clefia": 16,
    "lblock": 10,
    "warp": 16,
    "skinny": 16,
}


def _key_bytes(slug: str, variant: Optional[str]) -> int:
    slug = slug.lower()
    if slug == "present":
        return 16 if variant and "128" in variant else 10
    if slug in ("speck", "simon"):
        if not variant:
            raise ValueError(f"{slug} requires a variant such as {slug.upper()}32/64")
        parser = parse_speck_variant if slug == "speck" else parse_simon_variant
        _block, key_bits = parser(variant)
        return max(1, int(key_bits) // 8)
    if slug in _KEY_BYTES:
        return _KEY_BYTES[slug]
    raise ValueError(f"no default key size for '{slug}'; pass key_hex explicitly")


def _build_cipher(slug: str, variant: Optional[str], key: bytes, rounds: Optional[int]):
    slug = slug.lower()
    if len(key) * 8 not in (64, 80, 96, 112, 128, 160, 192, 224, 256):
        raise ValueError("key must be a standard byte length")
    if slug == "present":
        return PresentCipher(key, rounds=rounds)
    if slug == "gift":
        # GIFT-64 reference implementation uses a 128-bit key register.
        if len(key) != 16:
            key = key.ljust(16, b"\x00")[:16]
        return GiftCipher(key, rounds=int(rounds or 28))
    if slug == "speck":
        if not variant:
            raise ValueError("SPECK requires a variant such as SPECK32/64")
        block_bits, _key_bits = parse_speck_variant(variant)
        return SpeckCipher(key, block_bits // 2, rounds=rounds)
    if slug == "simon":
        if not variant:
            raise ValueError("SIMON requires a variant such as SIMON32/64")
        block_bits, _key_bits = parse_simon_variant(variant)
        return SimonCipher(key, block_bits // 2, rounds=rounds)
    if rounds is not None:
        raise ValueError(
            f"'{slug}' does not expose reduced-round construction in this evaluator; "
            "omit --rounds to evaluate the full cipher"
        )
    return create_cipher(slug, key.hex(), variant=variant)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _parity(value: int) -> int:
    return int(value).bit_count() & 1


def _log2(value: float) -> Optional[float]:
    if value is None or value <= 0:
        return None
    return round(math.log2(value), 4)


def _wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def _normal_sf(z: float) -> float:
    return 0.5 * math.erfc(z / math.sqrt(2.0))


def _poisson_sf(k: int, lam: float) -> float:
    """P(X >= k) for X ~ Poisson(lam), stable for tiny lam."""
    if k <= 0:
        return 1.0
    if lam <= 0:
        return 0.0
    # For very small lambda, P(X>=1) is enough and avoids underflow.
    if k == 1:
        return -math.expm1(-lam)
    term = math.exp(-lam)
    cdf = term
    for i in range(1, k):
        term *= lam / i
        cdf += term
    return max(0.0, min(1.0, 1.0 - cdf))


def _differential_half(cipher, block_bits: int, delta_in: int, delta_out: int,
                       samples: int, rng: random.Random) -> int:
    block_bytes = block_bits // 8
    hits = 0
    mask = (1 << block_bits) - 1
    for _ in range(samples):
        p = rng.getrandbits(block_bits)
        p2 = (p ^ delta_in) & mask
        c1 = int.from_bytes(cipher.encrypt_block(p.to_bytes(block_bytes, "big")), "big")
        c2 = int.from_bytes(cipher.encrypt_block(p2.to_bytes(block_bytes, "big")), "big")
        if (c1 ^ c2) == delta_out:
            hits += 1
    return hits


def _linear_half(cipher, block_bits: int, in_mask: int, out_mask: int,
                 samples: int, rng: random.Random) -> int:
    block_bytes = block_bits // 8
    count = 0
    for _ in range(samples):
        p = rng.getrandbits(block_bits)
        c = int.from_bytes(cipher.encrypt_block(p.to_bytes(block_bytes, "big")), "big")
        count += _parity((p & in_mask) ^ (c & out_mask))
    return count


def evaluate_differential(cipher: str, input_diff: str, output_diff: str,
                          variant: Optional[str] = None, rounds: Optional[int] = None,
                          samples: int = DEFAULT_SAMPLES, seed: Optional[int] = None,
                          key_hex: Optional[str] = None) -> Dict[str, Any]:
    if not input_diff or not output_diff:
        raise ValueError("differential evaluation requires input_diff and output_diff")
    samples = max(2, min(int(samples), MAX_SAMPLES))
    slug = cipher.lower()
    seed = int(seed if seed is not None else secrets.randbelow(2**31 - 1))
    if key_hex:
        key = bytes.fromhex(key_hex)
    else:
        key = random.Random(seed).randbytes(_key_bytes(slug, variant))
    cipher_obj = _build_cipher(slug, variant, key, rounds)
    block_bits = int(getattr(cipher_obj, "block_bytes", 8)) * 8
    delta_in = int(input_diff, 16)
    delta_out = int(output_diff, 16)
    if delta_in >= (1 << block_bits) or delta_out >= (1 << block_bits):
        raise ValueError(f"difference does not fit in {block_bits}-bit block")

    n1 = max(1, samples // 2)
    n2 = samples - n1
    rng1 = random.Random(seed)
    hits1 = _differential_half(cipher_obj, block_bits, delta_in, delta_out, n1, rng1)
    # Fresh key for the confirmation half: a distinguisher must not depend on
    # one lucky key.
    key2 = random.Random(seed + 1).randbytes(len(key))
    cipher_obj2 = _build_cipher(slug, variant, key2, rounds)
    hits2 = _differential_half(cipher_obj2, block_bits, delta_in, delta_out, n2,
                               random.Random(seed + 2))
    hits = hits1 + hits2
    p_hat = hits / samples
    p0 = 1.0 / (1 << block_bits)
    expected_random = samples * p0
    if p0 < 1 and expected_random < 30:
        p_value = _poisson_sf(hits, expected_random)
    else:
        z = (hits - expected_random) / math.sqrt(max(1e-300, expected_random * (1 - p0)))
        p_value = _normal_sf(z)
    ci_low, ci_high = _wilson(hits, samples)
    half_signal = []
    for h, n in ((hits1, n1), (hits2, n2)):
        half_p = h / n if n else 0.0
        half_signal.append(half_p > p0 and _poisson_sf(h, n * p0) < 0.05)
    confirmed = all(half_signal) and p_hat > p0 and p_value < 0.01
    significant = p_hat > p0 and p_value < 0.01
    if confirmed:
        verdict = "distinguisher_confirmed"
    elif significant:
        verdict = "candidate_only"
    elif hits == 0 and expected_random < 0.01:
        verdict = "inconclusive_low_data"
    else:
        verdict = "no_signal"
    return {
        "ok": True,
        "kind": "differential",
        "cipher": slug,
        "variant": variant,
        "rounds": rounds,
        "block_bits": block_bits,
        "input_diff": input_diff.lower(),
        "output_diff": output_diff.lower(),
        "samples": samples,
        "encryptions": samples * 2,
        "hits": hits,
        "probability": p_hat,
        "probability_log2": _log2(p_hat),
        "probability_ci95": [ci_low, ci_high],
        "random_baseline_log2": -block_bits,
        "advantage_log2": (_log2(p_hat) + block_bits) if p_hat > 0 else None,
        "expected_random_hits": expected_random,
        "p_value": p_value,
        "significant": significant,
        "confirmed": confirmed,
        "half_hits": [hits1, hits2],
        "verdict": verdict,
        "seed": seed,
        "key_source": "provided" if key_hex else "derived_from_seed",
    }


def evaluate_linear(cipher: str, input_mask: str, output_mask: str,
                    variant: Optional[str] = None, rounds: Optional[int] = None,
                    samples: int = DEFAULT_SAMPLES, seed: Optional[int] = None,
                    key_hex: Optional[str] = None) -> Dict[str, Any]:
    if not input_mask or not output_mask:
        raise ValueError("linear evaluation requires input_mask and output_mask")
    samples = max(2, min(int(samples), MAX_SAMPLES))
    slug = cipher.lower()
    seed = int(seed if seed is not None else secrets.randbelow(2**31 - 1))
    if key_hex:
        key = bytes.fromhex(key_hex)
    else:
        key = random.Random(seed).randbytes(_key_bytes(slug, variant))
    cipher_obj = _build_cipher(slug, variant, key, rounds)
    block_bits = int(getattr(cipher_obj, "block_bytes", 8)) * 8
    in_mask = int(input_mask, 16)
    out_mask = int(output_mask, 16)
    if in_mask >= (1 << block_bits) or out_mask >= (1 << block_bits):
        raise ValueError(f"mask does not fit in {block_bits}-bit block")

    n1 = max(1, samples // 2)
    n2 = samples - n1
    count1 = _linear_half(cipher_obj, block_bits, in_mask, out_mask, n1, random.Random(seed))
    key2 = random.Random(seed + 1).randbytes(len(key))
    cipher_obj2 = _build_cipher(slug, variant, key2, rounds)
    count2 = _linear_half(cipher_obj2, block_bits, in_mask, out_mask, n2, random.Random(seed + 2))
    count = count1 + count2
    # count is the number of samples with u XOR v = 1; correlation is
    # 1 - 2 * P(u XOR v = 1).
    correlation = 1.0 - 2.0 * count / samples
    z = (count - samples / 2.0) / math.sqrt(samples / 4.0)
    p_value = math.erfc(abs(z) / math.sqrt(2.0))
    half_signal = []
    for c, n in ((count1, n1), (count2, n2)):
        half_corr = 1.0 - 2.0 * c / n if n else 0.0
        half_z = (c - n / 2.0) / math.sqrt(n / 4.0) if n else 0.0
        half_signal.append(
            half_corr * correlation > 0 and abs(half_z) > 2.576
        )
    confirmed = all(half_signal) and abs(z) > 2.576
    significant = abs(z) > 2.576
    if confirmed:
        verdict = "distinguisher_confirmed"
    elif significant:
        verdict = "candidate_only"
    elif abs(z) < 1.0:
        verdict = "no_signal"
    else:
        verdict = "inconclusive_low_data"
    return {
        "ok": True,
        "kind": "linear",
        "cipher": slug,
        "variant": variant,
        "rounds": rounds,
        "block_bits": block_bits,
        "input_mask": input_mask.lower(),
        "output_mask": output_mask.lower(),
        "samples": samples,
        "encryptions": samples,
        "ones": count,
        "correlation": correlation,
        "abs_correlation": abs(correlation),
        "correlation_log2": _log2(abs(correlation)),
        "bias": abs(correlation) / 2.0,
        "z_score": z,
        "p_value": p_value,
        "significant": significant,
        "confirmed": confirmed,
        "half_ones": [count1, count2],
        "verdict": verdict,
        "seed": seed,
        "key_source": "provided" if key_hex else "derived_from_seed",
    }


def evaluate(method: str, cipher: str, **kwargs: Any) -> Dict[str, Any]:
    method = (method or "").lower()
    if method == "differential":
        return evaluate_differential(cipher, **kwargs)
    if method == "linear":
        return evaluate_linear(cipher, **kwargs)
    raise ValueError(f"unsupported method '{method}'; use differential or linear")


def to_markdown(result: Dict[str, Any]) -> str:
    kind = result.get("kind")
    lines = [
        "# 区分器统计复核",
        "",
        f"- 类型：`{kind}`",
        f"- 算法：`{result.get('cipher')}` {result.get('variant') or ''}",
        f"- 轮数：{result.get('rounds') if result.get('rounds') is not None else 'full'}",
        f"- 样本数：{result.get('samples')}（加密次数 {result.get('encryptions')}）",
        f"- 结论：**{result.get('verdict')}**（confirmed={result.get('confirmed')}, "
        f"significant={result.get('significant')}）",
        f"- seed：`{result.get('seed')}`；key：{result.get('key_source')}",
        "",
        "## 观测",
        "",
    ]
    if kind == "differential":
        lines.extend([
            f"- 输入差分：`{result.get('input_diff')}`",
            f"- 输出差分：`{result.get('output_diff')}`",
            f"- 命中：{result.get('hits')} / {result.get('samples')}",
            f"- 观测概率：2^({result.get('probability_log2')})；"
            f"95% CI p=[{result.get('probability_ci95')[0]:.3e}, {result.get('probability_ci95')[1]:.3e}]",
            f"- 随机基线：2^({result.get('random_baseline_log2')})；"
            f"优势：{result.get('advantage_log2')} bit",
            f"- 期望随机命中：{result.get('expected_random_hits'):.3g}；p 值：{result.get('p_value'):.3g}",
            f"- 两半命中：{result.get('half_hits')}",
        ])
    else:
        lines.extend([
            f"- 输入掩码：`{result.get('input_mask')}`",
            f"- 输出掩码：`{result.get('output_mask')}`",
            f"- 相关性：{result.get('correlation'):.6f}（|c|=2^({result.get('correlation_log2')})）",
            f"- z 分数：{result.get('z_score'):.3f}；p 值：{result.get('p_value'):.3g}",
            f"- 两半 ones：{result.get('half_ones')}",
        ])
    lines.extend([
        "",
        "## 解释边界",
        "",
        "- `distinguisher_confirmed`：两半独立数据（不同密钥）均显示同方向信号，且 p<0.01。",
        "- `candidate_only`：总体显著，但未通过两半独立确认，不能写成稳定区分器。",
        "- `inconclusive_low_data`：样本不足以排除/确认，需增加数据或换更强区分器。",
        "- `no_signal`：未观察到高于随机基线的信号。",
        "",
        "> 统计显著不等于完整密钥恢复；也不等于新颖。新颖性仍需查全文与基准库。",
        "",
    ])
    return "\n".join(lines)
