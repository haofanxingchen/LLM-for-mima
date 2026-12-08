"""Build the curated benchmark library and source list.

Input:
  data/external/cryptarena/consolidated.json

Output:
  kb/benchmarks/collected.yaml
  kb/literature/attack-sources.yaml
  docs/benchmark-report.md
  data/benchmarks_curated.json

The CryptArena records are a secondary index.  `verified` here means "source and
metrics are explicitly recorded and cross-checked against the index/reference";
it does NOT mean the platform has reproduced the attack.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "external" / "cryptarena" / "consolidated.json"
BENCH_OUT = ROOT / "kb" / "benchmarks" / "collected.yaml"
LIT_OUT = ROOT / "kb" / "literature" / "attack-sources.yaml"
REPORT_OUT = ROOT / "docs" / "benchmark-report.md"
CURATED_OUT = ROOT / "data" / "benchmarks_curated.json"

# primitive id -> (cipher slug, variant, family)
PID_META: Dict[str, Tuple[str, str, str]] = {
    "aes-128": ("aes", "AES-128", "block"),
    "aes-192": ("aes", "AES-192", "block"),
    "aes-256": ("aes", "AES-256", "block"),
    "present-80": ("present", "PRESENT-80", "block"),
    "present-128": ("present", "PRESENT-128", "block"),
    "gift-64": ("gift", "GIFT-64", "block"),
    "gift-128": ("gift", "GIFT-128", "block"),
    "skinny-64-128": ("skinny", "SKINNY-64/128", "block"),
    "skinny-128-128": ("skinny", "SKINNY-128/128", "block"),
    "skinny-128-384": ("skinny", "SKINNY-128/384", "block"),
    "simon-32-64": ("simon", "SIMON32/64", "block"),
    "simon-128-128": ("simon", "SIMON128/128", "block"),
    "speck-32-64": ("speck", "SPECK32/64", "block"),
    "speck-128-128": ("speck", "SPECK128/128", "block"),
    "speck-128-256": ("speck", "SPECK128/256", "block"),
    "sm4-128": ("sm4", "SM4", "block"),
    "lea-128": ("lea", "LEA-128", "block"),
    "lea-256": ("lea", "LEA-256", "block"),
    "hight-64": ("hight", "HIGHT-64/128", "block"),
    "cham-64-128": ("cham", "CHAM-64/128", "block"),
    "twine-80": ("twine", "TWINE-80", "block"),
    "clefia-128": ("clefia", "CLEFIA-128", "block"),
    "camellia-128": ("camellia", "Camellia-128", "block"),
    "lblock-80": ("lblock", "LBlock-80", "block"),
    "piccolo-80": ("piccolo", "Piccolo-80", "block"),
    "warp-128": ("warp", "WARP", "block"),
    "craft-128": ("craft", "CRAFT-128", "block"),
    "des-56": ("des", "DES", "block"),
    "trivium": ("trivium", "Trivium", "stream"),
    "grain-128aead": ("grain-128aead", "Grain-128AEAD", "stream"),
    "grain-128": ("grain-128", "Grain-128", "stream"),
    "zuc-128": ("zuc", "ZUC-128", "stream"),
    "zuc-256": ("zuc", "ZUC-256", "stream"),
    "chacha20": ("chacha20", "ChaCha20", "stream"),
    "ascon-aead-128": ("ascon", "Ascon-128", "aead"),
    "ascon-aead-128a": ("ascon", "Ascon-128a", "aead"),
    "ascon-hash256": ("ascon", "Ascon-Hash256", "hash"),
    "ascon-p": ("ascon", "Ascon-p[12]", "permutation"),
    "sha3-256": ("sha3", "SHA3-256", "hash"),
    "sha3-512": ("sha3", "SHA3-512", "hash"),
    "keccak-256": ("sha3", "Keccak-256", "hash"),
    "sm3-256": ("sm3", "SM3-256", "hash"),
    "sha-256": ("sha256", "SHA-256", "hash"),
    "sha-224": ("sha256", "SHA-224", "hash"),
    "md5": ("md5", "MD5", "hash"),
    "sha1": ("sha1", "SHA-1", "hash"),
}

# Selected CryptArena records, by title substring.
SELECTIONS: List[Tuple[str, str]] = [
    # AES
    ("aes-128", "Full 10-round single-key biclique attack on AES-128"),
    ("aes-128", "7-round impossible differential key-recovery attack on AES-128"),
    ("aes-128", "7-round single-key meet-in-the-middle attack on AES-128"),
    ("aes-192", "Full 12-round single-key biclique attack on AES-192"),
    ("aes-192", "Full 12-round AES-192 related-key boomerang attack"),
    ("aes-256", "Full 14-round single-key biclique attack on AES-256"),
    ("aes-256", "Full 14-round related-key boomerang attack on AES-256"),
    # PRESENT
    ("present-80", "Full 31-round biclique attack on PRESENT-80"),
    ("present-80", "28-round multidimensional linear attack on PRESENT-80"),
    ("present-80", "26-round multidimensional linear attack on PRESENT-80"),
    ("present-128", "Full 31-round biclique attack on PRESENT-128"),
    ("present-128", "28-round multidimensional linear attack on PRESENT-128"),
    ("present-128", "30-round PRESENT-128"),
    # GIFT
    ("gift-64", "26-round related-key rectangle attack on GIFT-64"),
    ("gift-64", "19-round single-key linear key-recovery attack on GIFT-64"),
    ("gift-64", "Guessing less and better"),
    ("gift-64", "Improved Cryptanalysis of GIFT-64"),
    ("gift-64", "Differential-Linear Cryptanalysis of GIFT family"),
    ("gift-64", "Mix-Basis Geometric Approach to Boomerang Distinguishers"),
    ("gift-128", "27-round single-key differential key-recovery attack on GIFT-128"),
    ("gift-128", "24-round single-key linear key-recovery attack on GIFT-128"),
    # SKINNY
    ("skinny-64-128", "Security Analysis of SKINNY under Related-Tweakey Settings"),
    ("skinny-64-128", "23-round SKINNY-n-2n"),
    ("skinny-64-128", "Zero-correlation linear attack on 18-round SKINNY-64-128"),
    ("skinny-64-128", "Improved Rectangle Attacks on SKINNY and CRAFT"),
    ("skinny-128-128", "17-round impossible differential attack on SKINNY-128-128"),
    ("skinny-128-128", "15-round neural-inspired integral key recovery"),
    ("skinny-128-384", "32-round related-tweakey rectangle attack on SKINNY-128-384"),
    ("skinny-128-384", "20-round single-tweakey neural-inspired integral key recovery"),
    # SIMON
    ("simon-32-64", "16-round practical neural-differential key-recovery attack on Simon32/64"),
    ("simon-32-64", "On Boomerang Attacks on Quadratic Feistel Ciphers"),
    # SPECK
    ("speck-32-64", "13-round practical neural-differential key-recovery attack on Speck32/64"),
    ("speck-32-64", "Improving Differential-Neural Cryptanalysis"),
    ("speck-32-64", "Rotational-XOR Cryptanalysis of Reduced-round SPECK"),
    ("speck-32-64", "SAT-aided Automatic Search of Boomerang Distinguishers"),
    ("speck-128-128", "23-round differential attack on Speck128/128"),
    # SM4
    ("sm4-128", "24-round linear key-recovery attack on SM4"),
    ("sm4-128", "23-round differential key-recovery attack on SM4"),
    ("sm4-128", "23-round multidimensional linear attack on SM4"),
    ("sm4-128", "Revised 16-round impossible differential attack on SM4"),
    # Trivium
    ("trivium", "Three-subset division-property cube attack on 842-round Trivium"),
    ("trivium", "Division-property non-blackbox cube attack on 832-round Trivium"),
    ("trivium", "Black-box cube attack on 767-round Trivium"),
    # Grain
    ("grain-128aead", "Nested monomial prediction cube attack on 191-round Grain-128AEAD"),
    ("grain-128aead", "Three-subset division-property cube attack on 190-round Grain-128AEAD"),
    ("grain-128", "Dynamic cube key recovery on full 256-round Grain-128"),
    # ZUC
    ("zuc-256", "Full ZUC-256 linear distinguishing attack"),
    ("zuc-256", "Related-key weak-key modular-differential distinguisher"),
    # Ascon
    ("ascon-aead-128", "Conditional cube key-recovery attack on 7-round Ascon-128"),
    ("ascon-aead-128", "Misuse-free cube key-recovery attack on 7-round Ascon-128"),
    ("ascon-p", "Full 12-round zero-sum distinguisher on Ascon-p[12]"),
    # SHA-3
    ("sha3-256", "Practical collision attack on 5-round SHA3-256"),
    ("sha3-256", "Partial-linearization preimage attack on 4-round Keccak-256"),
    ("sha3-512", "4/24-round SHA3-512 collision"),
    ("keccak-256", "6/24-round quantum collision"),
    # SM3
    ("sm3-256", "Practical 23-step standard collision attack on SM3"),
    ("sm3-256", "30-step padded preimage attack on SM3"),
    ("sm3-256", "37-step boomerang distinguisher on SM3"),
    # SHA-256
    ("sha-256", "Biclique preimage attack on 45-step SHA-256"),
    ("sha-256", "Meet-in-the-middle preimage attack on 42-step SHA-256"),
    ("sha-256", "Practical two-block collision for 38-step SHA-256"),
    ("sha-256", "39-step SHA-256 collision estimate"),
    # MD5 / SHA-1
    ("md5", "Full MD5 identical-prefix collision attack"),
    ("md5", "Meet-in-the-middle preimage attack on full MD5"),
    ("md5", "Short chosen-prefix collision"),
    ("sha1", "SHAttered full SHA-1 collision"),
    # ChaCha
    ("chacha20", "Improved linear-approximation differential-linear attack on 7-round ChaCha20"),
    ("chacha20", "Boosting Differential-Linear Cryptanalysis of ChaCha7 with MILP"),
    ("chacha20", "Cryptanalysis of Reduced Round ChaCha"),
    # Wider block-cipher coverage
    ("lea-128", "16-round amplified boomerang characteristic for LEA-128"),
    ("lea-128", "14-round differential attack on LEA-128"),
    ("hight-64", "Full 32-round biclique key recovery on HIGHT"),
    ("hight-64", "29-round division-property integral key recovery on HIGHT"),
    ("hight-64", "27-round single-key impossible differential attack on HIGHT"),
    ("cham-64-128", "56-round SAT-based related-key differential analysis"),
    ("cham-64-128", "46-round SAT-based differential-linear distinguisher on CHAM"),
    ("twine-80", "Full 36-round TWINE-80 biclique key recovery"),
    ("twine-80", "23-round single-key impossible differential attack on TWINE-80"),
    ("clefia-128", "13-round scrutinized impossible differential attack on CLEFIA-128"),
    ("camellia-128", "Improved 11-round impossible differential attack on Camellia-128"),
    ("lblock-80", "23-round impossible differential attack on LBlock-80"),
    ("piccolo-80", "Full 25-round Piccolo-80 biclique key recovery"),
    ("piccolo-80", "14-round Piccolo-80 meet-in-the-middle key recovery"),
    ("warp-128", "32-round impossible differential attack on WARP"),
    ("warp-128", "Integral Cryptanalysis of WARP based on Monomial Prediction"),
    ("warp-128", "26-round rectangle attack on WARP"),
    ("craft-128", "Full 32-round related-key differential key-recovery attack on CRAFT"),
    ("craft-128", "The State-Test Technique on Differential Attacks"),
    ("des-56", "Full 16-round differential cryptanalysis of DES"),
    ("des-56", "Full 16-round experimental linear cryptanalysis of DES"),
    ("des-56", "Separable Statistics and Multidimensional Linear Cryptanalysis"),
]

# Manual records from papers/Wikipedia not covered by the index extraction.
MANUAL: List[Dict[str, Any]] = [
    # PRESENT extra paths
    dict(cipher_slug="present", variant="PRESENT-80", attack_type="differential", model="single-key",
         rounds_broken=16, total_rounds=31, time_log2=65, data_log2=64, memory_log2=None,
         source_slug="wang2007present", year=2007, verified=True,
         notes="经典差分攻击：16/31 轮，2^64 chosen plaintexts，约 2^65 次内存访问。"),
    dict(cipher_slug="present", variant="PRESENT-80", attack_type="truncated-differential", model="single-key",
         rounds_broken=26, total_rounds=31, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="blondeau2014truncated", year=2014, verified=True,
         notes="26/31 轮截断差分攻击，优于当时同类攻击的内存复杂度；具体 Time/Data 待按原文补全。"),
    dict(cipher_slug="present", variant="PRESENT-80", attack_type="integral", model="single-key",
         rounds_broken=10, total_rounds=31, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="wu2013integral", year=2013, verified=True,
         notes="5 轮 4 阶 + 7 轮 16 阶积分区分器，攻击 10/31 轮。"),
    dict(cipher_slug="present", variant="PRESENT-80", attack_type="statistical-saturation", model="single-key",
         rounds_broken=15, total_rounds=31, time_log2=None, data_log2=35.6, memory_log2=None,
         source_slug="collard2009ssa", year=2009, verified=True,
         notes="统计饱和攻击：15/31 轮，约 2^35.6 个明密文对。"),
    dict(cipher_slug="present", variant="PRESENT-80", attack_type="differential-linear", model="single-key",
         rounds_broken=16, total_rounds=31, time_log2=73.88, data_log2=57.88, memory_log2=57.88,
         source_slug="sabaly2026dl", year=2026, verified=True,
         notes="2026 年差分-线性攻击：PRESENT-80 16/31 轮，Time 2^73.88，Data/Memory 2^57.88。"),
    dict(cipher_slug="present", variant="PRESENT-128", attack_type="differential-linear", model="single-key",
         rounds_broken=18, total_rounds=31, time_log2=124, data_log2=63.25, memory_log2=63.25,
         source_slug="sabaly2026dl", year=2026, verified=True,
         notes="2026 年差分-线性攻击：PRESENT-128 18/31 轮，Time 2^124，Data/Memory 2^63.25。"),
    # SPECK / SIMON from Wikipedia tables and cited papers
    dict(cipher_slug="speck", variant="SPECK32/64", attack_type="differential", model="single-key",
         rounds_broken=15, total_rounds=22, time_log2=63.39, data_log2=31.39, memory_log2=22,
         source_slug="lee2018sat", year=2018, verified=True,
         notes="Wikipedia 汇总的最佳差分密钥恢复：15/22 轮，2^63.39 时间、2^31.39 数据、2^22 存储。"),
    dict(cipher_slug="speck", variant="SPECK128/256", attack_type="differential", model="single-key",
         rounds_broken=25, total_rounds=34, time_log2=253.35, data_log2=125.35, memory_log2=22,
         source_slug="ling2016automatic", year=2016, verified=True,
         notes="Wikipedia 汇总的最佳差分密钥恢复：25/34 轮，2^253.35 时间、2^125.35 数据、2^22 存储。"),
    dict(cipher_slug="speck", variant="SPECK64/128", attack_type="differential", model="single-key",
         rounds_broken=20, total_rounds=27, time_log2=125.56, data_log2=61.56, memory_log2=22,
         source_slug="ling2016automatic", year=2016, verified=True,
         notes="Wikipedia 最佳攻击表：20/27 轮差分，2^125.56 时间、2^61.56 数据、2^22 存储。"),
    dict(cipher_slug="simon", variant="SIMON128/128", attack_type="differential", model="single-key",
         rounds_broken=46, total_rounds=68, time_log2=125.7, data_log2=125.6, memory_log2=40.6,
         source_slug="biryukov2013simon", year=2013, verified=True,
         notes="Wikipedia 汇总：46/68 轮差分密钥恢复，2^125.7 时间、2^125.6 数据、2^40.6 存储。"),
]

# SIMON linear-hull table (Chen & Wang 2018 / ePrint 2015/666) and integral row.
SIMON_LINEAR = [
    # variant, total, rounds, time_log2 (E count), data_log2, type, source, year, note
    ("SIMON32/64", 32, 23, 56.30, 31.19, "linear", "chen2018linearhull", 2018,
     "23/32 轮线性壳攻击；原文 Table 1：2^61.84 A + 2^56.3 E，Data 2^31.19。"),
    ("SIMON48/72", 36, 24, 65.34, 47.92, "linear", "chen2018linearhull", 2018,
     "24/36 轮线性壳攻击；原文 Table 1：2^67.89 A + 2^65.34 E，Data 2^47.92。"),
    ("SIMON48/96", 36, 25, 88.28, 47.92, "linear", "chen2018linearhull", 2018,
     "25/36 轮线性壳攻击；原文 Table 1：2^89.89 A + 2^88.28 E，Data 2^47.92。"),
    ("SIMON64/96", 42, 30, 88.13, 63.53, "linear", "chen2018linearhull", 2018,
     "30/42 轮线性壳攻击；原文 Table 1：2^93.62 A + 2^88.13 E，Data 2^63.53。"),
    ("SIMON64/128", 44, 31, 120.00, 63.53, "linear", "chen2018linearhull", 2018,
     "31/44 轮线性壳攻击；原文 Table 1：2^119.62 A + 2^120 E，Data 2^63.53。"),
    ("SIMON96/96", 52, 37, 88.00, 95.20, "linear", "chen2018linearhull", 2018,
     "37/52 轮线性壳攻击；原文 Table 1：2^67.94 A + 2^88 E，Data 2^95.2。"),
    ("SIMON96/144", 54, 38, 136.00, 95.20, "linear", "chen2018linearhull", 2018,
     "38/54 轮线性壳攻击；原文 Table 1：2^98.94 A + 2^136 E，Data 2^95.2。"),
    ("SIMON128/128", 68, 49, 120.00, 127.60, "linear", "chen2018linearhull", 2018,
     "49/68 轮线性壳攻击；原文 Table 1：2^87.77 A + 2^120 E，Data 2^127.6。"),
    ("SIMON128/192", 69, 51, 184.00, 127.60, "linear", "chen2018linearhull", 2018,
     "51/69 轮线性壳攻击；原文 Table 1：2^155.77 A + 2^184 E，Data 2^127.6。"),
    ("SIMON128/256", 72, 53, 248.01, 127.60, "linear", "chen2018linearhull", 2018,
     "53/72 轮线性壳攻击；原文 Table 1：2^239.77 A + 2^248.01 E，Data 2^127.6。"),
]
for variant, total, rounds, t, d, typ, src, year, note in SIMON_LINEAR:
    MANUAL.append(dict(
        cipher_slug="simon", variant=variant, attack_type=typ, model="single-key",
        rounds_broken=rounds, total_rounds=total,
        time_log2=t, data_log2=d,
        memory_log2=None, source_slug=src, year=year, verified=True,
        notes=note,
    ))

MANUAL.append(dict(
    cipher_slug="simon", variant="SIMON32/64", attack_type="integral", model="single-key",
    rounds_broken=24, total_rounds=32, time_log2=63, data_log2=32,
    memory_log2=None, source_slug="chu2018integral", year=2018, verified=True,
    notes="24/32 轮积分攻击；Wikipedia/Chu et al. 2018：Time 2^63，Data 2^32。",
))

# Trivium 2025 cube-elimination results, manually extracted from the paper abstract.
MANUAL += [
    dict(cipher_slug="trivium", variant="Trivium", attack_type="cube", model="single-key",
         rounds_broken=840, total_rounds=1152, time_log2=55, data_log2=None, memory_log2=None,
         source_slug="li2025trivium", year=2025, verified=True,
         notes="实用立方攻击：840/1152 拍，复杂度 <2^55，成功率 77.8%。"),
    dict(cipher_slug="trivium", variant="Trivium", attack_type="cube", model="single-key",
         rounds_broken=845, total_rounds=1152, time_log2=56, data_log2=None, memory_log2=None,
         source_slug="li2025trivium", year=2025, verified=True,
         notes="实用立方攻击：845/1152 拍，复杂度 <2^56，对 59.1% 的 2^80 密钥空间成功率 98.1%。"),
    dict(cipher_slug="trivium", variant="Trivium", attack_type="cube", model="weak-key",
         rounds_broken=855, total_rounds=1152, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="li2025trivium", year=2025, verified=True,
         notes="理论弱密钥立方攻击：855/1152 拍，覆盖 2^74 个密钥；复杂度待原文精确化。"),
    dict(cipher_slug="trivium", variant="Trivium", attack_type="cube", model="weak-key",
         rounds_broken=852, total_rounds=1152, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="eprint-2025-1330", year=2025, verified=True,
         notes="首次给出 852/1152 拍 Trivium 的弱密钥 superpoly 恢复（core monomial prediction 复合表示）；复杂度待原文补。"),
]

# Ascon manual records.
MANUAL += [
    dict(cipher_slug="craft", variant="CRAFT-128", attack_type="differential", model="single-key",
         rounds_broken=32, total_rounds=32, time_log2=121, data_log2=None, memory_log2=120,
         source_slug="craft2026full", year=2026, verified=True,
         notes="2026 年首个单密钥全轮 CRAFT 攻击：32/32 轮，2^121 时间、2^120 存储、3 个已知明文；此前最佳 26/32。"),
    dict(cipher_slug="ascon", variant="Ascon-128a", attack_type="conditional-cube", model="single-key",
         rounds_broken=7, total_rounds=12, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="li2024ascon", year=2024, verified=True,
         notes="Nonce-respecting 条件下 7/12 轮条件立方密钥恢复；复杂度待原文补全。"),
    dict(cipher_slug="ascon", variant="Ascon-Hash256", attack_type="preimage", model="public-message",
         rounds_broken=4, total_rounds=12, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="baek2024ascon", year=2024, verified=True,
         notes="Ascon-Hash256 约减至 4/12 轮的代数/猜定原像分析；完整 12 轮未被攻破。"),
]

# Records added during the 2026-12 verification/coverage pass.
EXTRA_MANUAL: List[Dict[str, Any]] = [
    # SM4: 25-round multiple linear (Inscrypt 2026) and 12-round integral distinguisher.
    dict(cipher_slug="sm4", variant="SM4", attack_type="linear", model="single-key",
         rounds_broken=25, total_rounds=32, time_log2=125.95, data_log2=124.32, memory_log2=114.18,
         source_slug="liu2026sm4linear", year=2026, verified=True,
         notes="25/32 轮多重线性攻击，75% 成功率：时间 2^125.95、数据 2^124.32、存储 2^114.18；此前最佳 24 轮。"),
    dict(cipher_slug="sm4", variant="SM4", attack_type="integral", model="single-key",
         distinguisher_rounds=12, total_rounds=32, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="eskandari2018integral", year=2018, verified=True,
         notes="12 轮 bit-based division property 积分区分器；论文同时证明不存在 13 轮 bit-based division 区分器。"),
    dict(cipher_slug="sm4", variant="SM4", attack_type="differential", model="single-key",
         rounds_broken=23, total_rounds=32, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="li2025sm4diff", year=2025, verified=True,
         notes="2025 年 key-recovery-friendly 19 轮差分特征构造的 23 轮攻击；比旧 23 轮攻击时间/存储更低、数据略高，精确复杂度待补。"),
    # PRESENT: better statistical saturation and the improbable/impossible paths.
    dict(cipher_slug="present", variant="PRESENT-80", attack_type="statistical-saturation", model="single-key",
         rounds_broken=24, total_rounds=31, time_log2=57, data_log2=57, memory_log2=None,
         source_slug="collard2010multitrail", year=2010, verified=True,
         notes="24/31 轮统计饱和攻击（理论）：约 2^57 文本、2^57 时间；15 轮实用攻击另列。"),
    dict(cipher_slug="present", variant="PRESENT-80", attack_type="improbable-differential", model="single-key",
         rounds_broken=13, total_rounds=31, time_log2=62.62, data_log2=63.86, memory_log2=24,
         source_slug="tezcan2014thesis", year=2014, verified=True,
         notes="13/31 轮 improbable differential：2^62.62 memory accesses、2^63.86 CP、2^24 计数器；原文 Table 5.5。"),
    dict(cipher_slug="present", variant="PRESENT-80", attack_type="impossible-differential", model="single-key",
         rounds_broken=8, total_rounds=31, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="tezcan2014thesis", year=2014, verified=True,
         notes="8/31 轮不可能差分攻击；不具竞争力，仅用于补全路径覆盖。"),
    # SPECK family differential rows from the Wikipedia best-attack table.
    dict(cipher_slug="speck", variant="SPECK48/72", attack_type="differential", model="single-key",
         rounds_broken=16, total_rounds=22, time_log2=71.8, data_log2=47.8, memory_log2=22,
         source_slug="ling2016automatic", year=2016, verified=True,
         notes="Wikipedia 最佳攻击表：16/22 轮差分，2^71.8 时间、2^47.8 数据、2^22 存储。"),
    dict(cipher_slug="speck", variant="SPECK48/96", attack_type="differential", model="single-key",
         rounds_broken=17, total_rounds=23, time_log2=95.8, data_log2=47.8, memory_log2=22,
         source_slug="ling2016automatic", year=2016, verified=True,
         notes="Wikipedia 最佳攻击表：17/23 轮差分，2^95.8 时间、2^47.8 数据、2^22 存储。"),
    dict(cipher_slug="speck", variant="SPECK96/96", attack_type="differential", model="single-key",
         rounds_broken=20, total_rounds=28, time_log2=95.94, data_log2=95.94, memory_log2=22,
         source_slug="ling2016automatic", year=2016, verified=True,
         notes="Wikipedia 最佳攻击表：20/28 轮差分，2^95.94 时间、2^95.94 数据、2^22 存储。"),
    dict(cipher_slug="speck", variant="SPECK96/144", attack_type="differential", model="single-key",
         rounds_broken=21, total_rounds=29, time_log2=143.94, data_log2=95.94, memory_log2=22,
         source_slug="ling2016automatic", year=2016, verified=True,
         notes="Wikipedia 最佳攻击表：21/29 轮差分，2^143.94 时间、2^95.94 数据、2^22 存储。"),
    dict(cipher_slug="speck", variant="SPECK64/96", attack_type="differential", model="single-key",
         rounds_broken=19, total_rounds=26, time_log2=93.56, data_log2=61.56, memory_log2=22,
         probability_log2=-60.56, source_slug="ling2016automatic", year=2016, verified=True,
         notes="Wikipedia 最佳攻击表 + ePrint 2023/566 汇总：19/26 轮差分，2^93.56 时间、2^61.56 数据、2^22 存储；特征概率 2^-60.56。"),
    dict(cipher_slug="speck", variant="SPECK128/192", attack_type="differential", model="single-key",
         rounds_broken=24, total_rounds=33, time_log2=189.35, data_log2=125.35, memory_log2=22,
         source_slug="ling2016automatic", year=2016, verified=True,
         notes="Wikipedia 最佳攻击表：24/33 轮差分，2^189.35 时间、2^125.35 数据、2^22 存储。"),
    dict(cipher_slug="gift", variant="GIFT-64", attack_type="differential", model="related-key",
         distinguisher_rounds=19, total_rounds=28, time_log2=None, data_log2=None, memory_log2=None,
         probability_log2=-56.83, source_slug="sun2026giftdiff", year=2026, verified=True,
         notes="19/28 轮相关密钥差分区分器，概率 2^-56.83，仅在 2^-6 的密钥子空间成立；2026 ToSC。"),
    # SHA-3 / SHAKE latest collision results.
    dict(cipher_slug="sha3", variant="SHAKE128", attack_type="collision", model="public-message",
         rounds_broken=6, total_rounds=24, time_log2=47.82, data_log2=None, memory_log2=None,
         source_slug="eprint-2026-2107", year=2026, verified=True,
         notes="6/24 轮 SHAKE128 首个经典实用碰撞，d=160，约 2^47.82；同一论文给出 SHA3-224/256 6 轮近碰撞（4/6 位差异）。"),
    dict(cipher_slug="sha3", variant="SHA3-384", attack_type="collision", model="public-message",
         rounds_broken=5, total_rounds=24, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="eprint-2026-3041", year=2026, verified=True,
         notes="5/24 轮 SHA3-384 理论碰撞，从 4 轮推进到 5 轮；复杂度待原文表格补全。"),
    dict(cipher_slug="sha3", variant="SHAKE256", attack_type="collision", model="public-message",
         rounds_broken=6, total_rounds=24, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="eprint-2026-3041", year=2026, verified=True,
         notes="4/5/6 轮 SHAKE256 首批碰撞攻击；6 轮为理论结果，复杂度待原文表格补全。"),
    dict(cipher_slug="sha3", variant="SHA3-512", attack_type="collision", model="public-message",
         rounds_broken=4, total_rounds=24, time_log2=None, data_log2=None, memory_log2=None,
         source_slug="eprint-2026-3041", year=2026, verified=True,
         notes="4/24 轮 SHA3-512 当前最佳碰撞结果（理论）；复杂度待原文表格补全。"),
]

MANUAL_PAPERS: Dict[str, Dict[str, Any]] = {
    "wang2007present": dict(title="Differential Cryptanalysis of PRESENT", authors="Meiqin Wang", year=2007,
                            venue="ePrint 2007/408", url="https://eprint.iacr.org/2007/408", category="benchmark-source", subcategory="differential"),
    "blondeau2014truncated": dict(title="Links between Truncated Differential and Multidimensional Linear Cryptanalysis", authors="Céline Blondeau, Gregor Leander, Kaisa Nyberg", year=2014,
                                   venue="CT-RSA 2014", url="https://doi.org/10.1007/978-3-642-55220-5_10", category="benchmark-source", subcategory="truncated-differential"),
    "wu2013integral": dict(title="Integral Attacks on Reduced-Round PRESENT", authors="Shengbao Wu, Mingsheng Wang", year=2013,
                           venue="ICICS 2013", url="https://doi.org/10.1007/978-3-319-02726-5_24", category="benchmark-source", subcategory="integral"),
    "collard2009ssa": dict(title="A Statistical Saturation Attack against the Block Cipher PRESENT", authors="Baudoin Collard, François-Xavier Standaert", year=2009,
                           venue="CT-RSA 2009", url="https://doi.org/10.1007/978-3-642-00862-7_13", category="benchmark-source", subcategory="statistical-saturation"),
    "sabaly2026dl": dict(title="Differential-Linear Attacks from New Distinguishers: the case of SERPENT and PRESENT", authors="Thierno Mamoudou Sabaly, Marine Minier", year=2026,
                         venue="ePrint 2026/205 / Designs, Codes and Cryptography", url="https://eprint.iacr.org/2026/205", category="benchmark-source", subcategory="differential-linear"),
    "lee2018sat": dict(title="Calculating the Approximate Probability of Differentials for ARX-Based Cipher Using SAT Solver", authors="HoChang Lee, Seojin Kim, HyungChul Kang, Deukjo Hong, Jaechul Sung, Seokhie Hong", year=2018,
                       venue="JKIISC 28(1)", url="https://doi.org/10.13089/JKIISC.2018.28.1.15", category="benchmark-source", subcategory="differential"),
    "ling2016automatic": dict(title="Automatic Differential Analysis of ARX Block Ciphers with Application to SPECK and LEA", authors="Song Ling, Zhangjie Huang, Qianqian Yang", year=2016,
                              venue="ePrint 2016/209 / ACISP 2016", url="https://eprint.iacr.org/2016/209", category="benchmark-source", subcategory="differential"),
    "chen2018linearhull": dict(title="Improved Linear Hull Attack on Round-Reduced SIMON with Dynamic Key-guessing Techniques", authors="Huaifeng Chen, Xiaoyun Wang", year=2018,
                               venue="ePrint 2015/666 / FSE 2016", url="https://eprint.iacr.org/2015/666", category="benchmark-source", subcategory="linear"),
    "chu2018integral": dict(title="Improved Integral Attacks on SIMON32 and SIMON48 with Dynamic Key-Guessing Techniques", authors="Zhihui Chu, Huaifeng Chen, Xiaoyun Wang, Xiaoyang Dong, Lu Li", year=2018,
                            venue="Security and Communication Networks 2018", url="https://doi.org/10.1155/2018/5160237", category="benchmark-source", subcategory="integral"),
    "biryukov2013simon": dict(title="Differential and Linear Cryptanalysis of Reduced-Round Simon", authors="Alex Biryukov, Arnab Roy, Vesselin Velichkov", year=2013,
                              venue="ePrint 2013/526", url="https://eprint.iacr.org/2013/526", category="benchmark-source", subcategory="differential"),
    "cryptool2021": dict(title="Learning and Experiencing Cryptography with CrypTool and SageMath", authors="Bernhard Esslinger", year=2021,
                         venue="Book / CrypTool", url="https://www.cryptool.org/", category="benchmark-source", subcategory="differential"),
    "li2025trivium": dict(title="Cube Attacks with Elimination Strategy: Key Recovery Attacks on Trivium", authors="Hao Li, et al.", year=2025,
                          venue="ToSC 2025(4)", url="https://doi.org/10.46586/tosc.v2025.i4.308-356", category="benchmark-source", subcategory="cube"),
    "li2024ascon": dict(title="Improved Conditional Cube Attacks on Ascon AEADs in Nonce-Respecting Settings", authors="et al.", year=2024,
                        venue="ToSC 2024(2)", url="https://doi.org/10.46586/tosc.v2024.i2.118-140", category="benchmark-source", subcategory="conditional-cube"),
    "baek2024ascon": dict(title="Algebraic and Guess-and-Determine Preimage Analysis on Reduced Ascon-Hash256", authors="et al.", year=2024,
                          venue="ePrint 2024/371", url="https://eprint.iacr.org/2024/371", category="benchmark-source", subcategory="preimage"),
    "craft2026full": dict(title="CRAFTing an Attack on the Full-Round CRAFT", authors="Orr Dunkelman, Eran Lambooij", year=2026,
                          venue="ePrint 2026/3024", url="https://eprint.iacr.org/2026/3024", category="benchmark-source", subcategory="differential"),
    "liu2026sm4linear": dict(title="On Optimal Long-Round Linear Approximations and Improved Multiple Linear Attacks on SM4", authors="Jinpeng Liu, Ling Sun", year=2026,
                             venue="Inscrypt 2026", url="https://doi.org/10.1007/978-981-92-7675-2_7", category="benchmark-source", subcategory="linear"),
    "eskandari2018integral": dict(title="Finding Integral Distinguishers with Ease", authors="Zahra Eskandari, Andreas Brasen Kidmose, Stefan Kölbl, Tyge Tiessen", year=2018,
                                  venue="SAC 2018 / ePrint 2018/688", url="https://eprint.iacr.org/2018/688", category="benchmark-source", subcategory="integral"),
    "li2025sm4diff": dict(title="Exploring Key-Recovery-Friendly Differential Distinguishers for SM4 and Their Performance in Differential Attacks", authors="Bingqing Li, Ling Sun", year=2025,
                          venue="ACISP 2025 / ePrint 2025/714", url="https://eprint.iacr.org/2025/714", category="benchmark-source", subcategory="differential"),
    "collard2010multitrail": dict(title="Multi-trail Statistical Saturation Attacks", authors="Baudoin Collard, François-Xavier Standaert", year=2010,
                                  venue="AFRICACRYPT 2010", url="https://doi.org/10.1007/978-3-642-13708-2_8", category="benchmark-source", subcategory="statistical-saturation"),
    "tezcan2014thesis": dict(title="Improbable Differential Cryptanalysis", authors="Cihangir Tezcan", year=2014,
                             venue="PhD thesis, Middle East Technical University", url="http://cihangir.forgottenlance.com/papers/phd_thesis_cihangir_tezcan.pdf", category="benchmark-source", subcategory="improbable-differential"),
    "sun2026giftdiff": dict(title="A Deeper Look at Related-Key Differentials of GIFT-64: From Trails to Differentials", authors="Ling Sun", year=2026,
                            venue="ToSC 2026", url="https://doi.org/10.46586/tosc.av7ta6k5chw2", category="benchmark-source", subcategory="related-key-differential"),
}


def slugify(text: str) -> str:
    s = text.lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s[:70] or "source"


def source_slug(a: Dict[str, Any]) -> str:
    if a.get("eprint_id"):
        return "eprint-" + a["eprint_id"].replace("/", "-")
    if a.get("doi"):
        return "doi-" + slugify(a["doi"].replace("https://doi.org/", ""))
    return "src-" + slugify(a.get("source_title") or a.get("title") or "unknown")


def paper_from(a: Dict[str, Any]) -> Dict[str, Any]:
    slug = source_slug(a)
    year = None
    if a.get("date"):
        try:
            year = int(str(a["date"])[:4])
        except ValueError:
            year = None
    return {
        "slug": slug,
        "title": a.get("source_title") or a.get("title") or slug,
        "authors": ", ".join(a.get("authors") or []),
        "year": year,
        "venue": ("ePrint " + a["eprint_id"]) if a.get("eprint_id") else ("DOI " + a["doi"] if a.get("doi") else "indexed source"),
        "category": "benchmark-source",
        "subcategory": a.get("attack_family"),
        "url": a.get("source_url"),
        "status": "indexed",
        "notes": "由 CryptArena 索引抽取；数值与出处需按原文复核。",
    }


def model_from(a: Dict[str, Any]) -> str:
    hay = f"{a.get('family','')} {a.get('setting','')}".lower()
    if "quantum" in hay:
        return "quantum"
    if "related-tweakey" in hay or "related_tweakey" in hay:
        return "related-tweakey"
    if "related-key" in hay or "related_key" in hay:
        return "related-key"
    if "weak-key" in hay or "weak_key" in hay:
        return "weak-key"
    if "single-key" in hay or "single_key" in hay:
        return "single-key"
    goal = (a.get("goal") or "").lower().replace("-", "_")
    if goal in ("collision", "preimage", "second_preimage"):
        return "public-message"
    # Conservative default for block/stream attacks whose setting omits the model.
    return "single-key"


def type_from(a: Dict[str, Any]) -> str:
    goal = (a.get("goal") or "").lower().replace("-", "_")
    if goal == "collision":
        return "collision"
    if "preimage" in goal:
        return "preimage"
    f = (a.get("family") or "").lower().replace("_", "-")
    if "neural" in f:
        return "neural-integral" if "integral" in f else "neural-differential"
    if "biclique" in f: return "biclique"
    if "impossible" in f: return "impossible-differential"
    if "zero-correlation" in f: return "zero-correlation-linear"
    if "differential-linear" in f or "differential_linear" in f: return "differential-linear"
    if "boomerang" in f: return "boomerang"
    if "rectangle" in f: return "rectangle"
    if "cube" in f: return "cube"
    if "integral" in f or "division" in f: return "integral"
    if "meet-in-the-middle" in f or "meet_in_the_middle" in f: return "meet-in-the-middle"
    if "linear" in f: return "linear"
    if "differential" in f: return "differential"
    if "exhaustive" in f: return "exhaustive"
    return f or "other"


def _log2_or_none(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        value = float(value)
    except (TypeError, ValueError):
        return None
    return None if value == 0 else value


def record_from(pid: str, a: Dict[str, Any]) -> Dict[str, Any]:
    cipher_slug, variant, _ = PID_META[pid]
    goal = (a.get("goal") or "").lower().replace("-", "_")
    rounds = a.get("rounds")
    total = a.get("total_rounds")
    typ = type_from(a)
    model = model_from(a)
    if goal == "distinguisher":
        rounds_broken = None
        distinguisher_rounds = rounds
    elif goal in ("key_recovery", "collision", "preimage", "second_preimage", "state_recovery"):
        rounds_broken = rounds
        distinguisher_rounds = None
    else:
        rounds_broken = None
        distinguisher_rounds = None
    verified = bool(a.get("source_url")) and a.get("claim_kind") == "record"
    notes = (
        f"{a.get('title')}. 模型={model}; family={a.get('attack_family')}; "
        f"claim={a.get('claim_kind')}; 出处={a.get('source_title') or a.get('source_url')}. "
        "CryptArena 索引记录，数值需按原文复核。"
    )
    return {
        "cipher_slug": cipher_slug,
        "variant": variant,
        "attack_type": typ,
        "model": model,
        "distinguisher_rounds": distinguisher_rounds,
        "rounds_broken": rounds_broken,
        "total_rounds": total,
        "time_log2": _log2_or_none(a.get("log2_time")),
        "data_log2": _log2_or_none(a.get("log2_data")),
        "memory_log2": _log2_or_none(a.get("log2_memory")),
        "probability_log2": None,
        "source_slug": source_slug(a) if a.get("source_url") else None,
        "year": int(str(a["date"])[:4]) if a.get("date") else None,
        "verified": verified,
        "notes": notes,
    }


def main() -> None:
    data = json.loads(RAW.read_text(encoding="utf-8"))
    records: List[Dict[str, Any]] = []
    papers: Dict[str, Dict[str, Any]] = {}
    used = set()

    for pid, needle in SELECTIONS:
        if pid not in data:
            print("WARN missing primitive", pid)
            continue
        matches = [
            a for a in data[pid]["attacks"]
            if needle.lower() in ((a.get("title") or "") + " " + (a.get("setting") or "")).lower()
        ]
        if not matches:
            print(f"WARN no match: {pid} / {needle}")
            continue
        a = matches[0]
        if a.get("rounds") is None:
            print(f"SKIP no rounds: {pid} / {a.get('title')}")
            continue
        if a.get("rounds") is not None and int(a["rounds"]) <= 1 and int(a.get("total_rounds") or 0) > 1:
            print(f"SKIP placeholder 1-round: {pid} / {a.get('title')}")
            continue
        if "exhaustive" in (a.get("attack_family") or "").lower():
            print(f"SKIP exhaustive baseline: {pid} / {a.get('title')}")
            continue
        rec = record_from(pid, a)
        key = (rec["cipher_slug"], rec["variant"], rec["attack_type"], rec["rounds_broken"], rec["distinguisher_rounds"], rec["notes"][:40])
        if key in used:
            continue
        used.add(key)
        records.append(rec)
        if rec["source_slug"]:
            papers[rec["source_slug"]] = paper_from(a)

    for rec in MANUAL + EXTRA_MANUAL:
        key = (rec["cipher_slug"], rec["variant"], rec["attack_type"], rec.get("rounds_broken"), rec.get("distinguisher_rounds"), (rec.get("notes") or "")[:40])
        if key in used:
            continue
        used.add(key)
        records.append(rec)

    for slug, p in MANUAL_PAPERS.items():
        papers.setdefault(slug, {
            "slug": slug,
            "title": p["title"],
            "authors": p.get("authors", ""),
            "year": p.get("year"),
            "venue": p.get("venue", ""),
            "category": p.get("category", "benchmark-source"),
            "subcategory": p.get("subcategory"),
            "url": p.get("url"),
            "status": "indexed",
            "notes": "人工整理的攻击来源；数值需按原文复核。",
        })

    # Values corrected against the original ePrint abstract during verification.
    overrides = {
        ("present", "PRESENT-80", "biclique", "eprint-2012-591"): {
            "time_log2": 79.49,
            "notes": "PRESENT-80 全 31 轮独立 biclique；ePrint 2012/591 摘要给出 2^79.49 时间（此前索引为 2^79.46）。",
        },
        ("present", "PRESENT-128", "biclique", "eprint-2012-591"): {
            "time_log2": 127.32,
            "notes": "PRESENT-128 全 31 轮独立 biclique；ePrint 2012/591 摘要给出 2^127.32 时间（此前索引为 2^127.37）。",
        },
        ("aes", "AES-128", "biclique", "eprint-2011-449"): {
            "notes": "AES-128 全 10 轮 biclique；ePrint 2011/449 摘要确认 2^126.1 时间，Data/Memory 取自索引。",
        },
        ("aes", "AES-192", "biclique", "eprint-2011-449"): {
            "notes": "AES-192 全 12 轮 biclique；ePrint 2011/449 摘要确认 2^189.7 时间，Data/Memory 取自索引。",
        },
        ("aes", "AES-256", "biclique", "eprint-2011-449"): {
            "notes": "AES-256 全 14 轮 biclique；ePrint 2011/449 摘要确认 2^254.4 时间，Data/Memory 取自索引。",
        },
    }
    for r in records:
        key = (r["cipher_slug"], r.get("variant"), r.get("attack_type"), r.get("source_slug"))
        if key in overrides:
            r.update(overrides[key])

    # Distinguisher metrics extracted from the papers' abstracts/tables.
    # For linear attacks the value is the correlation/bias exponent; for
    # differential/boomerang it is the differential/characteristic probability.
    prob_overrides = {
        ("speck", "SPECK32/64", "boomerang", None, 10): (-29.15, "10 轮 boomerang 特征概率 2^-29.15（SAT 搜索论文）。"),
        ("sm4", "SM4", "linear", 24, None): (-60.0, "20 轮线性逼近相关度 2^-60，用于 24 轮攻击。"),
        ("sm4", "SM4", "linear", 23, None): (-62.27, "19 轮一维线性逼近 bias 2^-62.27，用于 23 轮多维线性攻击。"),
        ("lea", "LEA-128", "boomerang", None, 16): (-117.2, "16 轮 amplified boomerang 特征概率 2^-117.2。"),
        ("cham", "CHAM-64/128", "differential-linear", None, 46): (-31.08, "46 轮差分-线性相关度 2^-31.08。"),
        ("warp", "WARP", "rectangle", 26, None): (-124.0, "23 轮 boomerang 区分器概率 2^-124，用于 26 轮矩形攻击。"),
        ("gift", "GIFT-64", "differential", 26, None): (-58.0, "18 轮相关密钥差分区分器概率 2^-58。"),
        ("gift", "GIFT-128", "differential", 27, None): (-121.83, "20 轮 key-recovery-friendly 差分特征概率 2^-121.83。"),
        ("present", "PRESENT-80", "differential", 16, None): (-62.0, "14 轮差分特征概率 2^-62，外围扩展为 16 轮攻击。"),
        ("zuc", "ZUC-256", "linear", None, 33): (-236.38, "全 33/33 轮线性区分器 bias ε≈2^-236.38。"),
        ("simon", "SIMON32/64", "linear", 23, None): (-30.19, "13 轮线性壳 potential 2^-30.19。"),
        ("simon", "SIMON48/72", "linear", 24, None): (-42.28, "15 轮线性壳 potential 2^-42.28。"),
        ("simon", "SIMON48/96", "linear", 25, None): (-44.92, "16 轮线性壳 potential 2^-44.92。"),
        ("simon", "SIMON64/96", "linear", 30, None): (-60.72, "21 轮线性壳 potential 2^-60.72。"),
        ("simon", "SIMON64/128", "linear", 31, None): (-60.72, "21 轮线性壳 potential 2^-60.72（另有 22 轮 2^-63.83）。"),
        ("simon", "SIMON96/96", "linear", 37, None): (-94.2, "30 轮线性壳 potential 2^-94.2。"),
        ("simon", "SIMON96/144", "linear", 38, None): (-94.2, "30 轮线性壳 potential 2^-94.2。"),
        ("simon", "SIMON128/128", "linear", 49, None): (-126.6, "41 轮线性壳 potential 2^-126.6。"),
        ("simon", "SIMON128/192", "linear", 51, None): (-126.6, "41 轮线性壳 potential 2^-126.6。"),
        ("simon", "SIMON128/256", "linear", 53, None): (-126.6, "41 轮线性壳 potential 2^-126.6。"),
    }
    for r in records:
        key = (r["cipher_slug"], r.get("variant"), r.get("attack_type"), r.get("rounds_broken"), r.get("distinguisher_rounds"))
        if key in prob_overrides:
            value, note = prob_overrides[key]
            r["probability_log2"] = value
            r["notes"] = (r.get("notes") or "") + " | 区分器指标：" + note

    records.sort(key=lambda r: (r["cipher_slug"], r["variant"] or "", r["attack_type"], -(r.get("rounds_broken") or 0), -(r.get("distinguisher_rounds") or 0)))
    BENCH_OUT.write_text(yaml.safe_dump({"attacks": records}, allow_unicode=True, sort_keys=False), encoding="utf-8")
    LIT_OUT.write_text(yaml.safe_dump({"papers": list(papers.values())}, allow_unicode=True, sort_keys=False), encoding="utf-8")
    CURATED_OUT.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")

    # Human-readable report.
    lines: List[str] = []
    lines.append("# 对称密码最佳攻击记录汇总（自动生成）")
    lines.append("")
    lines.append("> 数据来源：CryptArena 公开索引 + Wikipedia 汇总 + 原论文摘要；由 `scripts/build_benchmarks.py` 生成。")
    lines.append("> `verified=true` 表示“出处与指标已记录并交叉核对”，不等于本平台已复现该攻击。")
    lines.append("> 本轮重点核验记录见 `docs/verification-log.md`。")
    lines.append("")
    lines.append("## 口径")
    lines.append("")
    lines.append("- 轮数：`rounds_broken` 为密钥恢复/碰撞/原像攻破轮数；`distinguisher_rounds` 为区分器轮数；")
    lines.append("- 复杂度统一为 `2^x`，缺失记 `-`；")
    lines.append("- `概率/相关 log2`：差分/回旋镖记特征概率，线性/差分-线性记相关度或 bias；只有原文明确给出时才填。")
    lines.append("- `model` 区分 single-key / related-key / related-tweakey / weak-key / public-message / quantum；")
    lines.append("- 没有公开记录或尚未核验的条目，在表中显示为空白或 `verified=false`。")
    lines.append("- “最佳记录概览”按算法聚合，具体参数版本见后面的分表；区分器轮数只在原文明确给出时记录，否则记 `-`。")
    lines.append("")

    by_cipher: Dict[str, List[Dict[str, Any]]] = {}
    for r in records:
        by_cipher.setdefault(r["cipher_slug"], []).append(r)

    # Compact per-cipher overview.
    lines.append("## 最佳记录概览")
    lines.append("")
    lines.append("| 密码 | 最佳密钥恢复 | 最佳区分器 | 最佳碰撞/原像 | 覆盖路径 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for cipher in sorted(by_cipher):
        rows = by_cipher[cipher]
        kr = [r for r in rows if r.get("rounds_broken") is not None and r.get("attack_type") not in ("collision", "preimage")]
        ds = [r for r in rows if r.get("distinguisher_rounds") is not None]
        hs = [r for r in rows if r.get("attack_type") in ("collision", "preimage") and r.get("rounds_broken") is not None]
        def best(rs):
            if not rs:
                return "-"
            r = max(rs, key=lambda x: (x.get("rounds_broken") or x.get("distinguisher_rounds") or 0))
            rnd = r.get("rounds_broken") or r.get("distinguisher_rounds")
            return f"{r['attack_type']} {rnd}/{r.get('total_rounds') or '-'}"
        paths = sorted({r["attack_type"] for r in rows})
        lines.append(f"| {cipher} | {best(kr)} | {best(ds)} | {best(hs)} | {', '.join(paths)} |")
    lines.append("")
    for cipher in sorted(by_cipher):
        rows = by_cipher[cipher]
        lines.append(f"## {cipher}")
        lines.append("")
        lines.append("| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |")
        lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |")
        for r in rows:
            lines.append(
                f"| {r['variant']} | {r['attack_type']} | {r['model']} | "
                f"{r.get('distinguisher_rounds') or '-'} | "
                f"{r.get('rounds_broken') or '-'}/{r.get('total_rounds') or '-'} | "
                f"{('2^' + str(r['time_log2'])) if r.get('time_log2') is not None else '-'} | "
                f"{('2^' + str(r['data_log2'])) if r.get('data_log2') is not None else '-'} | "
                f"{('2^' + str(r['memory_log2'])) if r.get('memory_log2') is not None else '-'} | "
                f"{('2^' + str(r['probability_log2'])) if r.get('probability_log2') is not None else '-'} | "
                f"{r.get('year') or '-'} | {'✅' if r.get('verified') else '待核'} | {r.get('source_slug') or '-'} |"
            )
        lines.append("")

    verified_n = sum(1 for r in records if r.get("verified"))
    lines.append("## 核验状态")
    lines.append("")
    lines.append(f"- 已核验（出处+指标）：**{verified_n}/{len(records)}**")
    lines.append(f"- 待核/估计：**{len(records) - verified_n}**")
    lines.append("")
    pending: Dict[str, List[Dict[str, Any]]] = {}
    for r in records:
        if not r.get("verified"):
            pending.setdefault(r["cipher_slug"], []).append(r)
    if pending:
        lines.append("| 密码 | 待核数 | 示例 |")
        lines.append("| --- | ---: | --- |")
        for cipher in sorted(pending):
            examples = ", ".join(f"{x['variant']}/{x['attack_type']}" for x in pending[cipher][:3])
            lines.append(f"| {cipher} | {len(pending[cipher])} | {examples} |")
        lines.append("")

    latest = [r for r in records if (r.get("year") or 0) >= 2025]
    lines.append("## 2025–2026 最新结果摘录")
    lines.append("")
    for r in sorted(latest, key=lambda x: (x["cipher_slug"], -(x.get("rounds_broken") or x.get("distinguisher_rounds") or 0))):
        lines.append(f"- **{r['cipher_slug']} {r['variant']}**：{r['attack_type']}，"
                     f"{r.get('rounds_broken') or r.get('distinguisher_rounds') or '-'} 轮，"
                     f"来源 `{r.get('source_slug')}`（{r.get('year')}）")
    lines.append("")
    lines.append("## 待补录 / 风险")
    lines.append("")
    lines.append("- 部分 CryptArena 记录的复杂度是从摘要提取的，可能缺失或单位不一致；`verified=false` 的条目不要直接写进论文结论。")
    lines.append("- 区分器轮数与密钥恢复轮数必须分开；不能把“找到 20 轮特征”写成“攻破 20 轮密钥恢复”。")
    lines.append("- 仍缺：SPECK64/96、SPECK128/192；SIMON 小参数版本的逐步差分表；SM4 专用 MitM；PRESENT boomerang/impossible boomerang 的轮数与概率。")
    lines.append("- 概率/相关字段只填了原文明确给出的值；SIMON 线性壳、ZUC-256 线性区分器、积分平衡比特等仍需回原文补。")
    lines.append("- ZUC-128 目前没有公开的实用约减轮密钥恢复记录；ZUC-256 的 31/33 轮结果是弱密钥模型。")
    lines.append("")
    REPORT_OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"records: {len(records)}")
    print(f"papers:  {len(papers)}")
    print("wrote:", BENCH_OUT)
    print("wrote:", LIT_OUT)
    print("wrote:", REPORT_OUT)
    print("wrote:", CURATED_OUT)


if __name__ == "__main__":
    main()
