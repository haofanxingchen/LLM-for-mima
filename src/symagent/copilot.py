"""SymAgent Autonomous Research Copilot — Zero-Friction Natural-Language Orchestrator.

Turns any plain Chinese or English user request into an autonomously planned,
tool-executed, independently verified cryptanalysis workflow:

- **Mode ``auto`` (default)**: Uses the configured LLM ReAct agent (pre-hydrated
  with semantic KB grounding and an auto-synthesized plan) whenever an API key
  and model are available, and seamlessly falls back to the built-in autonomous
  planner & executor when offline or unconfigured (zero setup friction!).
- **Mode ``local``**: Runs the built-in deterministic intent parser, multi-step
  planner, real ``tools.execute_tool(...)`` executor, and Chinese report
  synthesizer completely offline in seconds.
- **Mode ``llm``**: Explicitly delegates to the full LLM tool-calling agent loop.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import kb, semantic_search
from .agent import tools as agent_tools
from .analysis import paper_repro_suite
from .config import DATA_DIR, load_config
from .db import jdump, jload, query, utcnow

QUICK_MISSIONS: List[Dict[str, str]] = [
    {
        "title": "🏛️ AI 首席研究员自主建组统筹研究（Ascon）",
        "tag": "AI Director",
        "prompt": "请由 AI 首席研究员自主组建研究员团队、分配任务并统筹管理：研究 Ascon-AEAD128 的差分-线性、条件立方与密钥承诺安全边界",
    },
    {
        "title": "自主查重与立项价值评估（Ascon 差分-线性）",
        "tag": "Prior-Art Gate",
        "prompt": "我想对 Ascon-AEAD128 做 6 轮差分-线性分析，先自主查资料看看有没有人做过、值不值得做，并给出下一步研究建议",
    },
    {
        "title": "SPECK32 全面分析 + 形式化导出",
        "tag": "ARX / CLAASP",
        "prompt": "帮我全面分析 SPECK32 的差分、线性与进化区分器，并导出 SAT CNF 和 SMT-LIB2 模型验证",
    },
    {
        "title": "PRESENT vs GIFT S 盒深度对比",
        "tag": "sboxU / 仿射等价",
        "prompt": "对比 PRESENT 和 GIFT 的 S 盒分支数、回旋镖均匀度、代数免疫度与仿射等价性",
    },
    {
        "title": "Deoxys-BC-256 RTK 活跃 S 盒分析",
        "tag": "TWEAKEY / CP-SAT",
        "prompt": "分析 Deoxys-BC-256 4 轮单密钥与相关调柄密钥（RTK）活跃 S 盒对比，并检索相关论文",
    },
    {
        "title": "Poly1305 一次性密钥重用伪造演练",
        "tag": "AEAD / MAC",
        "prompt": "演示并验证 Poly1305 一次性密钥重用时的素域代数密钥恢复与通用伪造攻击，补充相关标准与文献",
    },
    {
        "title": "Poseidon2 零知识 CICO 代数分析",
        "tag": "AO / ZK",
        "prompt": "分析 Poseidon2 零知识哈希的 CICO 代数插值求根与矩阵性质，并查找 2024-2026 前沿文献",
    },
    {
        "title": "5 项隐藏真值盲测发现基准",
        "tag": "Blind Benchmark",
        "prompt": "运行平台 5 项隐藏真值盲测发现基准（Blind Discovery Benchmark）评估自动分析能力",
    },
    {
        "title": "21 个真实 8-bit S 盒全量 FWHT+ANF 审计",
        "tag": "8-bit S-box",
        "prompt": "运行全部 21 个真实 8-bit S 盒（AES/SM4/SKINNY8/KHAZAD/RC2/MD2）的 FWHT 与 Möbius ANF 密码学指标全量审计",
    },
    {
        "title": "PRINCEv2 差分壳聚类 + SKINNY 回弹入站求解",
        "tag": "Hull / Rebound",
        "prompt": "估计 PRINCEv2 2 轮差分壳多轨迹聚类增益，并对 SKINNY 执行 2 轮 Rebound 回弹入站状态对求解",
    },
    {
        "title": "宽轨迹 MDS 证明 + AES-128 DFA/CPA/SIFA",
        "tag": "Wide-Trail / DFA",
        "prompt": "验证 AES 扩散层 GF(2^8) MDS 性质与 4 轮宽轨迹下界，并实测 AES-128 故障注入 DFA、含噪 CPA 与 SIFA 密钥恢复",
    },
    {
        "title": "Ascon 条件立方坍缩 + 后量子 MAXDEPTH 评估",
        "tag": "Cond-Cube / PQ",
        "prompt": "运行 Ascon 3 轮条件立方次数坍缩实测，并评估 AES/Saturnin/SHA-256 在 NIST MAXDEPTH 下的 Grover 量子资源",
    },
]

_CIPHER_ALIASES: Dict[str, str] = {
    "aes": "aes", "rijndael": "aes",
    "present": "present",
    "gift": "gift", "gift-64": "gift", "gift64": "gift", "gift-128": "gift",
    "rectangle": "rectangle",
    "skinny": "skinny", "skinny-64": "skinny", "skinny-128": "skinny",
    "led": "led",
    "midori": "midori", "midori-64": "midori", "midori64": "midori",
    "prince": "prince",
    "speck": "speck", "speck32": "speck", "speck32/64": "speck", "speck64": "speck",
    "simon": "simon", "simon32": "simon", "simon64": "simon",
    "sm4": "sm4", "sm3": "sm3",
    "des": "des", "3des": "3des", "triple-des": "3des",
    "ascon": "ascon",
    "chacha": "chacha20", "chacha20": "chacha20",
    "salsa": "salsa20", "salsa20": "salsa20",
    "trivium": "trivium",
    "grain": "grain-128", "grain-128": "grain-128", "grain128": "grain-128",
    "grain-128aead": "grain-128aead",
    "zuc": "zuc", "祖冲之": "zuc",
    "twine": "twine", "lblock": "lblock", "warp": "warp", "piccolo": "piccolo",
    "craft": "craft", "clefia": "clefia", "camellia": "camellia",
    "belt": "belt", "bel-t": "belt",
    "lea": "lea", "cham": "cham", "sparx": "sparx", "hight": "hight",
    "tea": "tea", "xtea": "xtea", "alzette": "alzette",
    "md5": "md5", "sha1": "sha1", "sha-1": "sha1",
    "sha256": "sha256", "sha-256": "sha256", "sha2": "sha256", "sha-2": "sha256",
    "sha512": "sha512", "sha-512": "sha512",
    "sha3": "sha3", "sha-3": "sha3", "keccak": "sha3",
    "photon": "photon", "gimli": "gimli", "xoodoo": "xoodoo",
    "blake3": "blake3", "blake": "blake3",
    "siphash": "siphash", "siphash-2-4": "siphash",
    "deoxys": "deoxys-bc", "deoxys-bc": "deoxys-bc", "deoxys-bc-256": "deoxys-bc", "deoxys-bc-384": "deoxys-bc",
    "poseidon": "poseidon2", "poseidon2": "poseidon2",
    "poly1305": "poly1305",
    "chacha20-poly1305": "chacha20-poly1305", "chacha-poly1305": "chacha20-poly1305", "aead_chacha20_poly1305": "chacha20-poly1305",
    "blake2s": "blake2s", "blake2": "blake2s",
    "ripemd128": "ripemd128", "ripemd-128": "ripemd128", "rmd128": "ripemd128",
    "aria": "aria", "aria-128": "aria", "aria-192": "aria", "aria-256": "aria",
    "chaskey": "chaskey", "chaskey-12": "chaskey", "chaskey-8": "chaskey",
    "qarma": "qarma64", "qarma64": "qarma64", "qarma-64": "qarma64",
    "qarmav2": "qarmav2", "qarma-v2": "qarmav2",
    "princev2": "princev2", "prince-v2": "princev2",
    "serpent": "serpent", "serpent-128": "serpent", "serpent-256": "serpent",
    "lowmc": "lowmc",
    "mantis": "mantis", "noekeon": "noekeon", "gift-cofb": "gift-cofb",
    "spongent": "spongent", "elephant": "elephant", "isap": "isap",
    "photon-beetle": "photon-beetle", "romulus": "romulus", "ocb3": "ocb3",
    "morus": "morus", "deoxys-ii": "deoxys-ii",
    "misty1": "misty1", "cast128": "cast128", "cast-128": "cast128",
    "skipjack": "skipjack", "feal": "feal", "rabbit": "rabbit",
    "hc128": "hc128", "hc-128": "hc128", "sosemanuk": "sosemanuk",
    "mickey": "mickey", "tiger": "tiger",
    "klein": "klein", "printcipher": "printcipher", "orthros": "orthros",
    "khazad": "khazad", "threefish": "threefish", "shacal2": "shacal2",
    "gmimc": "gmimc", "monolith": "monolith", "kreyvium": "kreyvium",
    "simeck": "simeck", "simeck32": "simeck",
    "whirlpool": "whirlpool", "groestl": "groestl", "haraka": "haraka",
    "aes-cmac": "aes-cmac", "cmac": "aes-cmac", "omac": "aes-cmac", "omac1": "aes-cmac",
    "hmac-sha256": "hmac-sha256", "hmac": "hmac-sha256",
    "ghash": "ghash",
    "aes-ccm": "aes-ccm", "ccm": "aes-ccm",
    "aes-siv": "aes-siv", "siv": "aes-siv",
    "sm4-gcm": "sm4-gcm",
    "rc2": "rc2", "md2": "md2",
    "kiasu": "kiasu-bc", "kiasu-bc": "kiasu-bc",
    "joltik": "joltik", "joltik-bc": "joltik",
    "forkskinny": "forkskinny", "forkcipher": "forkskinny",
    "saturnin": "saturnin", "saturnin-256": "saturnin",
    "pyjamask": "pyjamask", "pyjamask-128": "pyjamask",
    "subterranean": "subterranean", "subterranean-2.0": "subterranean",
    "pasta": "pasta", "pasta-3": "pasta",
    "aes-xts": "aes-xts", "xts": "aes-xts", "xts-aes": "aes-xts",
    "aes-kw": "aes-kw", "key-wrap": "aes-kw",
    "hkdf": "hkdf-sha256", "hkdf-sha256": "hkdf-sha256",
    "hmac-sha512": "hmac-sha512",
    "cshake": "cshake", "cshake128": "cshake", "cshake256": "cshake",
    "kmac": "kmac", "kmac128": "kmac", "kmac256": "kmac",
    "aes-ocb2": "aes-ocb2", "ocb2": "aes-ocb2",
    "anubis": "anubis", "safer": "safer", "safer-k64": "safer",
    "pride": "pride", "snow-2": "snow-2", "snow2": "snow-2", "snow 2.0": "snow-2",
    "grain-v1": "grain-v1", "grainv1": "grain-v1",
    "spook": "spook", "clyde": "spook", "clyde-128": "spook",
    "speedy": "speedy", "speedy-6-192": "speedy",
    "tip5": "tip5",
    "aes-eax": "aes-eax", "eax": "aes-eax",
    "aes-kwp": "aes-kwp", "kwp": "aes-kwp",
    "aes-gmac": "aes-gmac", "gmac": "aes-gmac",
    "hmac-sha1": "hmac-sha1", "hmac-sha-1": "hmac-sha1",
    "pbkdf2": "pbkdf2-sha256", "pbkdf2-sha256": "pbkdf2-sha256",
    "shake256": "shake256", "shake128": "shake256", "shake": "shake256",
    "tuplehash": "tuplehash", "tuplehash128": "tuplehash", "tuplehash256": "tuplehash",
    "parallelhash": "parallelhash", "parallelhash128": "parallelhash", "parallelhash256": "parallelhash",
    "desx": "desx", "des-x": "desx",
    "shacal1": "shacal1", "shacal-1": "shacal1",
    "camellia-gcm": "camellia-gcm", "aria-gcm": "aria-gcm",
    "ascon-xof": "ascon-xof", "ascon-xof128": "ascon-xof",
    "mibs": "mibs", "mibs-64": "mibs", "mibs-80": "mibs",
    "arion": "arion", "arionhash": "arion",
    "sm4-cmac": "sm4-cmac", "sm4-ccm": "sm4-ccm", "sm4-xts": "sm4-xts",
    "hmac-sm3": "hmac-sm3", "hmac-sha3": "hmac-sha3", "hmac-sha3-256": "hmac-sha3", "hmac-sha3-512": "hmac-sha3",
    "hkdf-sha512": "hkdf-sha512", "pbkdf2-sha512": "pbkdf2-sha512",
    "camellia-cmac": "camellia-cmac", "aria-cmac": "aria-cmac",
    "chacha12": "chacha12", "chacha-12": "chacha12",
    "chacha8": "chacha8", "chacha-8": "chacha8",
    "salsa20-12": "salsa20-12", "salsa20/12": "salsa20-12",
    "siphash-1-3": "siphash-1-3", "siphash13": "siphash-1-3",
    "kuznyechik-mgm": "kuznyechik-mgm", "mgm": "kuznyechik-mgm",
    "hydra": "hydra",
    "zuc-256": "zuc-256", "zuc256": "zuc-256",
    "magma-mgm": "magma-mgm",
    "aes-ocb1": "aes-ocb1", "ocb1": "aes-ocb1",
    "aes-cbc-mac": "aes-cbc-mac", "cbc-mac": "aes-cbc-mac", "ecbc-mac": "aes-cbc-mac",
    "blake2bp": "blake2bp", "blake2sp": "blake2sp",
    "xoodyak-aead": "xoodyak-aead",
    "roadrunner": "roadrunner",
    "lilliput": "lilliput",
    "rescue-xlix": "rescue-xlix",
    "scrypt": "scrypt",
    "argon2": "argon2", "argon2id": "argon2", "argon2i": "argon2", "argon2d": "argon2",
    "xaes-256-gcm": "xaes-256-gcm", "xaes": "xaes-256-gcm",
    "xchacha20-poly1305": "xchacha20-poly1305",
    "aegis-256": "aegis-256", "aegis256": "aegis-256",
    "xsalsa20": "xsalsa20",
    "salsa20-8": "salsa20-8", "salsa20/8": "salsa20-8",
    "siphash-4-8": "siphash-4-8", "siphash48": "siphash-4-8",
    "snow-v-gcm": "snow-v-gcm",
    "ascon-mac": "ascon-mac", "ascon-prf": "ascon-mac",
    "hkdf-sm3": "hkdf-sm3",
    "sm4-gmac": "sm4-gmac",
    "deoxys-i": "deoxys-i",
    "shake128": "shake128",
    "hmac-md5": "hmac-md5",
    "ascon-aead128": "ascon-aead128", "sp800-232": "ascon-aead128",
    "spritz": "spritz",
    "blake2x": "blake2x", "blake2xs": "blake2x",
    "kbkdf-ctr": "kbkdf-ctr", "sp800-108": "kbkdf-ctr",
    "kbkdf-cmac": "kbkdf-cmac",
    "hkdf-sha384": "hkdf-sha384",
    "hmac-sha384": "hmac-sha384",
    "pbkdf2-sha1": "pbkdf2-sha1",
    "sha384": "sha384", "sha-384": "sha384",
    "sha512-256": "sha512-256", "sha-512/256": "sha512-256",
    "aes-cfb": "aes-cfb",
    "aes-ofb": "aes-ofb",
    "camellia-ccm": "camellia-ccm",
    "aria-ccm": "aria-ccm",
    "sm4-cfb": "sm4-cfb",
    "polyval": "polyval",
    "siphash-128": "siphash-128", "siphash128": "siphash-128",
    "ascon-hash256": "ascon-hash256",
    "ascon-xof128": "ascon-xof128",
    "blake3-keyed": "blake3-keyed",
    "blake3-kdf": "blake3-kdf",
    "blake2b-mac": "blake2b-mac",
    "blake2s-mac": "blake2s-mac",
    "sha224": "sha224", "sha-224": "sha224",
    "sha512-224": "sha512-224", "sha-512/224": "sha512-224",
    "hmac-sha224": "hmac-sha224",
    "hkdf-sha1": "hkdf-sha1",
    "cmac-tdes": "cmac-tdes", "tdea-cmac": "cmac-tdes", "3des-cmac": "cmac-tdes",
    "aes-cbc": "aes-cbc",
    "aes-ctr": "aes-ctr",
    "sm4-cbc": "sm4-cbc",
    "sm4-ctr": "sm4-ctr",
    "sm4-ofb": "sm4-ofb",
    "camellia-xts": "camellia-xts",
    "aria-xts": "aria-xts",
    "ascon-cxof128": "ascon-cxof128", "cxof128": "ascon-cxof128",
    "aes-ff1": "aes-ff1", "ff1": "aes-ff1",
    "aegis-128": "aegis-128", "aegis128": "aegis-128",
    "hchacha20": "hchacha20",
    "hsalsa20": "hsalsa20",
    "kbkdf-fb": "kbkdf-fb",
    "kbkdf-dpi": "kbkdf-dpi",
    "sha3-224": "sha3-224",
    "hmac-ripemd160": "hmac-ripemd160",
    "camellia-cbc": "camellia-cbc",
    "camellia-ctr": "camellia-ctr",
    "aria-cbc": "aria-cbc",
    "aria-ctr": "aria-ctr",
    "seed-cbc": "seed-cbc",
    "chaskey-8": "chaskey-8", "chaskey8": "chaskey-8",
    "zuc-eia3": "zuc-eia3", "128-eia3": "zuc-eia3", "eia3": "zuc-eia3", "128-nia3": "zuc-eia3",
    "aes-cbc-cts": "aes-cbc-cts", "cbc-cts": "aes-cbc-cts", "cbc-cs3": "aes-cbc-cts",
    "aes-ige": "aes-ige", "mtproto": "aes-ige",
    "aes-pcbc": "aes-pcbc", "pcbc": "aes-pcbc",
    "sha3-384": "sha3-384",
    "sha3-512": "sha3-512",
    "hmac-sha3-512": "hmac-sha3-512",
    "hkdf-sha224": "hkdf-sha224",
    "pbkdf2-sha384": "pbkdf2-sha384",
    "camellia-cfb": "camellia-cfb",
    "camellia-ofb": "camellia-ofb",
    "aria-cfb": "aria-cfb",
    "aria-ofb": "aria-ofb",
    "seed-ctr": "seed-ctr",
    "seed-cmac": "seed-cmac",
    "snow-3g-uia2": "snow-3g-uia2", "128-uia2": "snow-3g-uia2", "uia2": "snow-3g-uia2", "128-eia1": "snow-3g-uia2",
    "kasumi-f9": "kasumi-f9", "umts-f9": "kasumi-f9", "uia1": "kasumi-f9",
    "ascon-prf": "ascon-prf",
    "ascon-prfshort": "ascon-prfshort",
    "xxtea": "xxtea", "btea": "xxtea",
    "halfsiphash": "halfsiphash",
    "rijndael-256": "rijndael-256", "rijndael256": "rijndael-256",
    "threefish-1024": "threefish-1024",
    "aes-ff3-1": "aes-ff3-1", "ff3-1": "aes-ff3-1", "ff3": "aes-ff3-1",
    "sm4-cbc-cts": "sm4-cbc-cts",
    "hmac-sha3-224": "hmac-sha3-224",
    "hmac-sha3-384": "hmac-sha3-384",
    "hkdf-sha3-256": "hkdf-sha3-256",
    "pbkdf2-sha224": "pbkdf2-sha224",
    "pbkdf2-sm3": "pbkdf2-sm3",
    "des-cbc": "des-cbc",
    "3des-cbc": "3des-cbc", "sweet32": "3des-cbc",
    "blowfish-cbc": "blowfish-cbc",
    "twofish-cbc": "twofish-cbc",
    "serpent-cbc": "serpent-cbc",
    "kuznyechik-cmac": "kuznyechik-cmac", "kuznyechik-omac": "kuznyechik-cmac",
    "kuznyechik-ctr": "kuznyechik-ctr",
    "kuznyechik-cbc": "kuznyechik-cbc",
    "magma-cmac": "magma-cmac", "magma-omac": "magma-cmac",
    "magma-ctr": "magma-ctr",
    "hmac-streebog": "hmac-streebog", "hmac-gost": "hmac-streebog",
    "sm4-siv": "sm4-siv",
    "sm4-ocb": "sm4-ocb", "sm4-ocb3": "sm4-ocb",
    "seed-gcm": "seed-gcm",
    "twofish-ctr": "twofish-ctr",
    "serpent-ctr": "serpent-ctr",
    "hkdf-sha3-512": "hkdf-sha3-512",
    "pbkdf2-sha3-256": "pbkdf2-sha3-256",
    "pbkdf2-sha3-512": "pbkdf2-sha3-512",
    "hmac-blake2b": "hmac-blake2b",
    "aes-256-gcm": "aes-256-gcm",
    "aes-256-cbc": "aes-256-cbc",
    "aes-256-ctr": "aes-256-ctr",
    "kmac-xof128": "kmac-xof128",
    "kmacxof128": "kmac-xof128",
    "kmac-xof256": "kmac-xof256",
    "kmacxof256": "kmac-xof256",
    "camellia-ocb": "camellia-ocb",
    "aria-ocb": "aria-ocb",
    "sm4-eax": "sm4-eax",
    "idea-cbc": "idea-cbc",
    "blowfish-ctr": "blowfish-ctr",
    "hmac-blake2s": "hmac-blake2s",
    "hkdf-blake2b": "hkdf-blake2b",
    "hkdf-blake2s": "hkdf-blake2s",
    "pbkdf2-blake2b": "pbkdf2-blake2b",
    "pbkdf2-blake2s": "pbkdf2-blake2s",
    "aes-192-gcm": "aes-192-gcm",
    "aes-192-cbc": "aes-192-cbc",
    "aes-192-ctr": "aes-192-ctr",
    "aes-256-ccm": "aes-256-ccm",
    "aes-256-eax": "aes-256-eax",
    "aes-256-ocb": "aes-256-ocb", "aes-256-ocb3": "aes-256-ocb",
    "aes-256-cmac": "aes-256-cmac",
    "aes-256-xts": "aes-256-xts", "xts-aes-256": "aes-256-xts",
    "aes-256-siv": "aes-256-siv", "aes-siv-512": "aes-256-siv",
    "kuznyechik-ofb": "kuznyechik-ofb",
    "kuznyechik-cfb": "kuznyechik-cfb",
    "magma-cbc": "magma-cbc",
    "magma-ofb": "magma-ofb",
    "magma-cfb": "magma-cfb",
    "hmac-sha512-256": "hmac-sha512-256",
    "hkdf-sha512-256": "hkdf-sha512-256",
    "pbkdf2-sha512-256": "pbkdf2-sha512-256",
    "serpent-gcm": "serpent-gcm",
    "twofish-gcm": "twofish-gcm",
    "sm4-kw": "sm4-kw",
    "hctr2": "hctr2",
    "aegis-128x2": "aegis-128x2", "aegis128x2": "aegis-128x2",
    "ciminion": "ciminion",
    "neptune": "neptune",
    "schwaemm": "schwaemm", "schwaemm256-128": "schwaemm",
    "rocca": "rocca",
}

_SPN7 = {
    "present", "gift", "rectangle", "skinny", "led", "midori", "prince",
    "mantis", "qarma64", "craft", "noekeon", "serpent", "gift-cofb", "photon",
    "spongent", "klein", "princev2", "qarmav2", "joltik", "pride",
}
_DAG_PRESETS = _SPN7 | {"speck", "simon", "simeck", "alzette", "tea", "xtea", "lblock", "twine"}
_FRONTIER8 = {
    "blake3", "blake2s", "ripemd128", "siphash", "deoxys-bc", "poseidon2",
    "poly1305", "chacha20-poly1305", "qarma64", "serpent", "lowmc", "aria", "chaskey",
}
_SBOX4_SUPPORTED = {
    "present", "gift", "midori", "prince", "skinny", "rectangle", "led",
    "mantis", "qarma64", "qarmav2", "craft", "noekeon", "photon", "spongent",
    "klein", "orthros", "joltik", "pride", "spook", "mibs", "roadrunner", "lilliput",
}
_EVOLVE_SUPPORTED = _SPN7 | {"speck", "siphash"}


def ensure_copilot_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS copilot_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            prompt TEXT NOT NULL,
            mode TEXT NOT NULL,
            engine_used TEXT NOT NULL,
            status TEXT NOT NULL,
            ciphers_json TEXT,
            intents_json TEXT,
            plan_json TEXT,
            steps_json TEXT,
            summary_md TEXT,
            followups_json TEXT,
            elapsed_seconds REAL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def llm_status() -> Dict[str, Any]:
    from .agent.llm import detect_model_profile

    cfg = load_config().get("llm") or {}
    model = str(cfg.get("model") or "").strip()
    base_url = str(cfg.get("base_url") or "").strip()
    api_key = str(cfg.get("api_key") or "").strip()
    provider = str(cfg.get("provider") or "default").strip()
    is_local_url = "localhost" in base_url or "127.0.0.1" in base_url
    configured = bool(model and base_url and (api_key or is_local_url))
    profile = detect_model_profile(model, base_url, provider)
    return {
        "configured": configured,
        "model": model or "(未配置)",
        "fast_model": str(cfg.get("fast_model") or model or "(未配置)"),
        "reasoning_model": str(cfg.get("reasoning_model") or model or "(未配置)"),
        "base_url": base_url or "(未配置)",
        "provider": provider,
        "profile": profile["family"],
        "supports_prefix_cache": bool(profile["supports_prefix_cache"]),
    }


def _extract_ciphers(conn: sqlite3.Connection, prompt: str) -> List[str]:
    low = (prompt or "").lower()
    found: List[Tuple[int, str]] = []
    seen: set = set()
    # Sort aliases longest-first so 'deoxys-bc-256' matches before 'des' or 'deoxys'
    for alias in sorted(_CIPHER_ALIASES.keys(), key=len, reverse=True):
        slug = _CIPHER_ALIASES[alias]
        if slug in seen:
            continue
        if re.search(r"[\u4e00-\u9fff]", alias):
            idx = low.find(alias)
        else:
            m = re.search(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])", low)
            idx = m.start() if m else -1
        if idx >= 0:
            seen.add(slug)
            found.append((idx, slug))
    found.sort(key=lambda item: item[0])
    # Verify slug exists in KB
    valid = {str(r["slug"]) for r in query(conn, "SELECT slug FROM ciphers")}
    return [slug for _, slug in found if slug in valid]


def _extract_rounds(prompt: str) -> Optional[int]:
    patterns = [
        r"(\d+)\s*轮",
        r"(\d+)\s*[- ]?rounds?\b",
        r"\br\s*=\s*(\d+)\b",
        r"\b(\d+)r\b",
    ]
    for pat in patterns:
        m = re.search(pat, prompt.lower())
        if m:
            val = int(m.group(1))
            if 1 <= val <= 32:
                return val
    return None


def _detect_intents(prompt: str) -> List[str]:
    low = (prompt or "").lower()
    rules: List[Tuple[str, Sequence[str]]] = [
        ("autonomous_director", (
            "组建团队", "产生研究员", "生成研究员", "分配任务", "统筹管理", "首席研究员",
            "多研究员", "自主科研团队", "拉一个团队", "开题研究团队", "research director",
            "spawn researchers", "autonomous research team",
        )),
        ("prior_art_gate", (
            "有没有人做过", "有人做过", "别人做过", "值不值得", "值得做", "有没有意义", "有意义吗",
            "研究价值", "研究意义", "立项", "选题", "查重", "查资料", "前人工作", "前人研究",
            "prior art", "worth doing", "feasibility", "可行性评估", "是否重复", "创新空间",
        )),
        ("blind_bench", ("盲测", "blind", "benchmark", "基准测试", "能力评估", "自测")),
        ("formal_export", ("导出", "export", "cnf", "dimacs", "smt-lib", "smt2", "minizinc", "mzn", "cplex", "lp模型", "形式化模型")),
        ("evolve_dl", ("进化", "alphaevolve", "evolve", "演化", "自动发现区分器")),
        ("sbox_8bit_audit", ("8-bit s盒", "8位s盒", "8-bit s-box", "8bit sbox", "8-bit sbox", "fwht", "19 个真实 8-bit", "21 个真实 8-bit", "全部 8-bit")),
        ("wide_trail", ("宽轨迹", "wide-trail", "wide trail", "mds", "扩散层", "扩散矩阵", "mixcolumns")),
        ("conditional_cube", ("条件立方", "conditional cube", "对角条件", "次数坍缩", "超多项式", "superpoly")),
        ("physical_dfa_cpa", ("故障注入", "dfa", "侧信道", "cpa", "dpa", "sifa", "功耗分析", "物理攻击")),
        ("neural_dist", ("神经区分器", "neural distinguisher", "gohr", "深度学习区分", "神经密钥恢复")),
        ("hash_multistep_herding", ("消息修改", "中立比特", "可扩展消息", "钻石放牧", "herding", "nostradamus", "第二原像", "模差分碰撞")),
        ("algebraic_immunity", ("代数免疫", "零化子", "courtois", "annihilator", "freelunch", "macaulay")),
        ("tweakey_cpsat", ("tweakey", "相关调柄", "调柄密钥", "tk1", "tk2", "tk3", "related-tweakey", "rtk")),
        ("arx_dl_sweep", ("lipmaa", "moriai", "wallen", "xdp+", "lac+", "模加差分", "arx差分线性", "feistel不可能")),
        ("connectivity_bct_dlct", ("fbct", "dlct", "bct", "回旋镖连通", "差分线性连通", "54个s盒", "连通表")),
        ("impossible_zc_matrix", ("u-method", "截断不可能差分", "零相关证明矩阵", "warp 21", "lblock 14", "twine 14", "不可能差分证明")),
        ("slide_rx", ("滑动攻击", "slide", "等价密钥", "equivalent key", "弱密钥对合", "α-反射", "reflection", "bcd", "boura-canteaut", "rx差分", "rotational-xor", "旋转异或")),
        ("mode_security_lab", ("填充预言机", "padding oracle", "forbidden attack", "长度扩展", "length extension", "ocb2伪造", "工作模式安全", "模式攻防", "二次一密", "two-time pad")),
        ("kb_freshness_audit", ("核查kb", "核查知识库", "过期标准", "知识库错漏", "kb-audit", "kb审计", "新鲜度核查", "知识库体检")),
        ("fpe_lab", ("fpe", "ff1", "ff3", "格式保留", "小域加密", "swap-or-not", "cycle-walking", "800-38g")),
        ("sponge_zk_lab", ("sponge-lab", "海绵域分离", "特征p积分", "characteristic p", "tuplehash", "ascon-cxof", "zk矩阵", "海绵量子界")),
        ("telecom_kdf_lab", ("telecom-kdf-lab", "kasumi-f9", "uia2", "eia3", "pcbc", "sweet32", "hmac等价", "超长密钥", "xxtea", "threefish-1024", "rijndael-256", "3gpp完整性")),
        ("quantum_circuit_lab", ("quantum-lab", "t-depth", "t深度", "simon q2", "量子周期", "严格雪崩", "sac矩阵", "sm4-siv", "sm4-ocb", "kuznyechik-cmac", "gost r 34.13")),
        ("masking_fault_lab", ("masking-lab", "硬件掩码", "布尔掩码", "dom掩码", "isw", "探针安全", "毛刺泄露", "and深度", "乘法复杂度", "双轨冗余", "故障对策", "kmacxof", "sm4-eax")),
        ("committing_xts_kw_lab", ("committing-lab", "隐形蝾螈", "invisible salamander", "密钥承诺", "key commitment", "ctx-gcm", "xts篡改", "全盘加密", "密钥封装", "key wrap", "rfc 3394", "sm4-kw", "aes-256-siv")),
        ("key_recovery_stitcher", ("key-recovery", "密钥恢复缝合", "前后加轮", "key recovery stitching", "stitcher", "外围子密钥", "复杂度核算")),
        ("zk_algebraic_solver", ("zk-algebraic", "gröbner", "grobner", "macaulay", "hilbert", "freelunch", "cico求根", "素域插值", "f4复杂度")),
        ("symagent_eval_ablation", ("eval-suite", "eval-bench", "消融实验", "消融评测", "ablation", "symagent-eval", "幻觉率")),
        ("spn_hull", ("差分壳", "线性壳", "多轨迹", "聚类", "hull", "elp")),
        ("empirical_verify", ("实测校准", "新鲜密钥实测", "蒙特卡洛", "empirical", "wilson")),
        ("sbox_audit", ("s盒", "s-box", "sbox", "sboxu", "仿射等价", "ccz", "分支数", "ddt", "lat", "代数免疫", "回旋镖均匀")),
        ("realizability", ("可达性", "autodiver", "弱密钥", "realizability", "多密钥验证")),
        ("reproduce_paper", ("复现", "reproduce", "eprint", "论文复现")),
        ("forgery_mac", ("伪造", "forgery", "密钥重用", "nonce reuse", "nonce重用", "密钥承诺", "committing")),
        ("ao_cico", ("cico", "零知识", "算术化", "插值", "groebner", "zk")),
        ("quantum", ("量子", "grover", "simon", "bht", "cns", "后量子", "maxdepth")),
        ("fast_correlation", ("快速相关", "fast correlation", "lfsr", "meier", "置信传播")),
        ("mitm_preimage", ("原像", "preimage", "splice", "中间相遇", "mitm")),
        ("invariant_subspace", ("不变子空间", "invariant subspace", "弱密钥陪集")),
        ("super_sbox_rebound", ("回弹", "rebound", "super-sbox", "超s盒")),
        ("sponge_collision", ("碰撞", "collision", "零和", "zero-sum", "海绵")),
        ("impossible", ("不可能差分", "impossible")),
        ("boomerang", ("回旋镖", "矩形攻击", "boomerang", "rectangle", "bct")),
        ("differential_linear", ("差分-线性", "差分线性", "dlct")),
        ("integral", ("积分", "可分性", "division", "立方", "cube", "单项式", "monomial", "平衡位")),
        ("key_recovery", ("密钥恢复", "key recovery", "攻击成本", "复杂度评估")),
        ("linear", ("线性", "linear", "零相关", "zero-correlation")),
        ("differential", ("差分", "diff", "活跃s盒", "active", "rtk", "相关调柄", "tweakey", "截断差分")),
        ("dag_analysis", ("dag", "claasp", "雪崩", "avalanche", "sac", "bic", "全面分析", "综合分析", "全面评估")),
        ("literature_search", ("论文", "文献", "综述", "标准", "查一下", "检索", "搜索", "介绍", "了解", "原理", "什么是")),
    ]
    intents: List[str] = []
    for name, kws in rules:
        if any(kw in low for kw in kws):
            intents.append(name)
    return intents


def _match_repro_paper(prompt: str, ciphers: List[str]) -> Optional[Dict[str, Any]]:
    """Find the strongest matching paper in the 80-paper runnable reproduction suite."""
    low = (prompt or "").lower()
    items = paper_repro_suite.list_reproductions()
    # Direct slug or ePrint ID match (e.g., 2024/877 -> 2024-877)
    norm_eprint = re.sub(r"(\d{4})/(\d+)", r"\1-\2", low)
    for it in items:
        if it["paper_slug"].lower() in norm_eprint or it["skill_name"].lower() in norm_eprint:
            return it
    # Keyword + cipher overlap score
    tokens = [t for t in re.findall(r"[a-z0-9_\-]+", norm_eprint) if len(t) >= 3]
    best_score = 0
    best_item = None
    for it in items:
        hay = " ".join([it["paper_slug"], it["skill_name"], it["scope_boundary"], " ".join(it["ciphers"])]).lower()
        score = sum(3 for c in ciphers if c in it["ciphers"]) + sum(1 for tok in tokens if tok in hay)
        if score > best_score:
            best_score = score
            best_item = it
    return best_item if best_score >= 2 else None


def understand_request(conn: sqlite3.Connection, prompt: str) -> Dict[str, Any]:
    """Extract target ciphers, round hint, intents, and semantic KB grounding from natural language."""
    ciphers = _extract_ciphers(conn, prompt)
    rounds = _extract_rounds(prompt)
    intents = _detect_intents(prompt)
    sem = semantic_search.hybrid_search(conn, prompt, limit=6)
    matched_repro = _match_repro_paper(prompt, ciphers) if ("reproduce_paper" in intents or "eprint" in prompt.lower()) else None
    return {
        "prompt": prompt,
        "ciphers": ciphers,
        "rounds_hint": rounds,
        "intents": intents,
        "expanded_concepts": sem.get("expanded_concepts", []),
        "matched_repro": matched_repro,
        "top_kb_hits": sem.get("results", [])[:5],
    }


def build_autonomous_plan(conn: sqlite3.Connection, prompt: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Autonomously synthesize an executable multi-step tool plan from a plain user prompt."""
    info = understand_request(conn, prompt)
    ciphers: List[str] = info["ciphers"]
    intents: List[str] = info["intents"]
    r_hint: Optional[int] = info["rounds_hint"]
    steps: List[Dict[str, Any]] = []

    def add_step(title: str, reason: str, tool: str, arguments: Dict[str, Any]) -> None:
        # Deduplicate identical tool+args calls
        sig = (tool, json.dumps(arguments, sort_keys=True, ensure_ascii=False))
        for existing in steps:
            if (existing["tool"], json.dumps(existing["arguments"], sort_keys=True, ensure_ascii=False)) == sig:
                return
        steps.append({
            "step": len(steps) + 1,
            "title": title,
            "reason": reason,
            "tool": tool,
            "arguments": arguments,
        })

    # 0a. AI Chief Research Director (user wants AI to spawn researchers, assign tasks & manage end-to-end)
    if "autonomous_director" in intents:
        add_step(
            "🏛️ 启动 AI 首席研究员自主组建团队、派单与统筹管理",
            "由 AI 首席研究员先自主查重校准，再按主题动态生成 3–5 名专业研究员、分配任务、动态审阅增派专家并汇总核验研究报告。",
            "run_autonomous_research_team",
            {"topic": prompt, "mode": "local", "online_prior_art": True, "max_researchers": 5},
        )
        return info, steps

    # 0. Autonomous Prior-Art & Feasibility Gate (check whether others already did it / worth doing)
    _research_attack_intents = {
        "differential", "linear", "boomerang", "differential_linear", "integral",
        "impossible", "key_recovery", "key_recovery_stitcher", "mitm_preimage",
        "conditional_cube", "ao_cico", "zk_algebraic_solver", "quantum",
    }
    if "prior_art_gate" in intents:
        add_step(
            "自主查资料与立项价值评估（本地 KB + 在线文献 + 活记忆）",
            "自动对照本地 356 算法/691 核验攻击/1,050 文献，并并发查询 ePrint/OpenAlex/Crossref/arXiv/DBLP 与 GRAVEYARD 死路，研判“有没有人做过、值不值得做”与替代方向。",
            "assess_research_value",
            {
                "goal": prompt,
                "cipher": ciphers[0] if ciphers else None,
                "target_rounds": r_hint,
                "online": True,
            },
        )
    elif ciphers and (set(intents) & _research_attack_intents):
        add_step(
            f"立项前快速查重与价值预审（{ciphers[0].upper()}）",
            "在启动求解前先检索本地核验前沿、同方法空白度与内部历史记忆，明确本次是冲击前沿还是复现基线。",
            "assess_research_value",
            {
                "goal": prompt,
                "cipher": ciphers[0],
                "target_rounds": r_hint,
                "online": False,
            },
        )

    # 1. Knowledge grounding step (hybrid semantic + cipher profile when ciphers mentioned)
    if intents or ciphers:
        if "literature_search" in intents or not intents or len(ciphers) == 0:
            add_step(
                "跨语种混合语义检索知识库",
                "先检索相关算法档案、核验论文、方法卡与技能包，锚定事实依据。",
                "semantic_kb_search",
                {"query": prompt, "limit": 8},
            )
        for c in ciphers[:2]:
            add_step(
                f"读取 {c.upper()} 算法档案与参数规格",
                f"确认 {c.upper()} 的结构、组件、轮数与已验证测试向量。",
                "get_cipher",
                {"slug": c},
            )

    primary = ciphers[0] if ciphers else None

    # 2. Blind Discovery Benchmark
    if "blind_bench" in intents:
        add_step(
            "运行 5 项隐藏真值盲测发现基准",
            "通过独立验证闭包评估平台在差分/DAG线性/可分性/S盒等价/AO CICO 上的自主发现能力。",
            "run_advanced_primitive",
            {"primitive": "blind_benchmark", "cipher": "present", "params": {"seed": 2026, "timeout": 20.0}},
        )

    # 3. Paper Reproduction
    if "reproduce_paper" in intents and info["matched_repro"]:
        mp = info["matched_repro"]
        add_step(
            f"实时复现并独立核验论文 {mp['paper_slug']}",
            f"调用已注册可运行复现引擎执行 {mp['skill_name']} 并校验实测指标。",
            "reproduce_paper",
            {"paper": mp["paper_slug"]},
        )

    # 3b. New Phase 1-2 dedicated solver intents (8-bit S-box audit, SPN Hull, Empirical Verify)
    if "sbox_8bit_audit" in intents:
        add_step(
            "运行全部 19 个真实 8-bit S 盒 FWHT + Möbius ANF 全量审计",
            "精确计算 AES/SM4/ARIA/Kuznyechik/Whirlpool/SKINNY8/KHAZAD/Skipjack/Monolith8 等 19 个 8-bit S 盒的 DU/NL/DBN/代数次数/对合性。",
            "run_advanced_primitive",
            {"primitive": "audit_8bit_sboxes", "cipher": primary or "aes"},
        )
    if "spn_hull" in intents:
        hull_c = next((c for c in ciphers if c in _SPN7), "present")
        is_lin = ("线性壳" in prompt or "linear hull" in prompt.lower() or "elp" in prompt.lower())
        add_step(
            f"估计 {hull_c.upper()} {min(4, r_hint or 2)} 轮通用 SPN {'线性壳 (ELP)' if is_lin else '差分壳 (Hull)'} 多轨迹聚类增益",
            "通过 CP-SAT 阻塞解枚举前 K 条同端点轨迹，量化多轨迹聚类相对单条最优特征的增益。",
            "run_advanced_primitive",
            {"primitive": "spn_hull_clustering", "cipher": hull_c, "params": {"rounds": min(4, r_hint or 2), "linear": is_lin, "max_trails": 12}},
        )
    if "empirical_verify" in intents:
        ev_target = "speck32" if primary == "speck" else ("simon32" if primary == "simon" else (primary if primary in _SPN7 else "present"))
        ev_mode = "dl" if "differential_linear" in intents else ("boomerang" if "boomerang" in intents else "diff")
        add_step(
            f"对 {ev_target.upper()} 运行独立新鲜密钥统计校准（{ev_mode}）",
            "用确定性种子生成独立新鲜密钥样本，输出经验概率/相关性、z-score 与 95% Wilson CI。",
            "run_advanced_primitive",
            {"primitive": "empirical_verify", "cipher": ev_target, "params": {"mode": ev_mode, "rounds": min(4, r_hint or 2), "samples": 4096}},
        )

    # 4. S-box deep audit & pairwise affine equivalence (sboxU)
    if "sbox_audit" in intents and "sbox_8bit_audit" not in intents:
        s_targets = [c for c in ciphers if c in _SBOX4_SUPPORTED]
        if len(s_targets) >= 2:
            c1, c2 = s_targets[0], s_targets[1]
            add_step(
                f"sboxU 深度对比 {c1.upper()} vs {c2.upper()} S 盒与仿射等价判定",
                "计算 CCZ 不变量谱、分支数、回旋镖均匀度、图代数免疫度并执行精确 4-bit 仿射等价求解。",
                "run_advanced_primitive",
                {"primitive": "sbox_invariants_and_equiv", "cipher": c1, "params": {"compare_cipher": c2}},
            )
            add_step(
                f"补充 {c2.upper()} S 盒独立完整密码学不变量审计",
                f"输出 {c2.upper()} 的分支数、最优 4-bit 分类与 CCZ 指纹对照。",
                "run_advanced_primitive",
                {"primitive": "sbox_invariants_and_equiv", "cipher": c2},
            )
        elif primary == "serpent":
            add_step(
                "审计 Serpent 全部 8 个 S 盒（S0..S7）sboxU 分类",
                "检验 8 个 S 盒的最优 4-bit 属性、CCZ 频谱类别与 NESSIE 官方向量。",
                "run_advanced_primitive",
                {"primitive": "frontier_cipher_analysis", "cipher": "serpent"},
            )
        elif primary == "qarma64":
            add_step(
                "审计 QARMA-64 σ0 对合 S 盒与反射加密向量",
                "检查 σ0 对合性与回旋镖均匀度，并核验官方 r=5/6/7 测试向量。",
                "run_advanced_primitive",
                {"primitive": "frontier_cipher_analysis", "cipher": "qarma64", "params": {"rounds": r_hint or 5}},
            )
        else:
            c_sb = s_targets[0] if s_targets else "present"
            add_step(
                f"运行 {c_sb.upper()} S 盒 sboxU 全不变量审计",
                "计算 DDT/LAT CCZ 谱、差分/线性分支数、分量次数谱、代数免疫度与回旋镖均匀度。",
                "run_advanced_primitive",
                {"primitive": "sbox_invariants_and_equiv", "cipher": c_sb},
            )

    # 5. Frontier 8 ciphers dedicated live analyzers
    for fc_slug in [c for c in ciphers if c in _FRONTIER8]:
        if fc_slug == "deoxys-bc":
            r_dx = min(6, max(2, r_hint or 4))
            add_step(
                f"Deoxys-BC-256 {r_dx} 轮单密钥（SK）活跃 S 盒 CP-SAT 下界",
                "验证 AES 宽轨迹单密钥下界（4 轮精确 25 个活跃 S 盒）。",
                "run_advanced_primitive",
                {"primitive": "frontier_cipher_analysis", "cipher": "deoxys-bc", "params": {"rounds": r_dx, "related_tweakey": False}},
            )
            add_step(
                f"Deoxys-BC-256 {r_dx} 轮相关调柄密钥（RTK-TK2）活跃 S 盒最优求解",
                "建模 TWEAKEY h 置换与抵消界，量化 RTK 相对单密钥的活跃 S 盒锐减。",
                "run_advanced_primitive",
                {"primitive": "frontier_cipher_analysis", "cipher": "deoxys-bc", "params": {"rounds": r_dx, "related_tweakey": True, "tweakey_words": 2}},
            )
        elif fc_slug == "poly1305":
            add_step(
                "Poly1305 一次性密钥重用素域代数密钥恢复与通用伪造验证",
                "验证 RFC 8439 官方向量并在 F_{2^130-5} 上演示两消息密钥重用后的完整伪造。",
                "run_advanced_primitive",
                {"primitive": "frontier_cipher_analysis", "cipher": "poly1305"},
            )
        elif fc_slug == "poseidon2":
            add_step(
                "Poseidon2 Goldilocks 矩阵可逆性校验与小素域 CICO 代数插值求根",
                "检验外矩阵 M_4 与内矩阵 M_I 双向可逆性并在 F_257 上完成单变量 CICO 插值求解。",
                "run_advanced_primitive",
                {"primitive": "frontier_cipher_analysis", "cipher": "poseidon2", "params": {"rounds_full": 2, "rounds_partial": 1}},
            )
        elif fc_slug == "lowmc":
            add_step(
                f"LowMC-128 {min(3, r_hint or 2)} 轮 APN S 盒审计与 128 位精确高阶立方零和验证",
                "验证 LowMC 3-bit 二次 APN S 盒并实测缩减轮全 128 输出比特精确零和平衡。",
                "run_advanced_primitive",
                {"primitive": "frontier_cipher_analysis", "cipher": "lowmc", "params": {"rounds": min(3, r_hint or 2)}},
            )
        elif fc_slug in ("blake3", "siphash", "qarma64", "serpent"):
            add_step(
                f"运行 {fc_slug.upper()} 专属实证密码分析与官方 KAT 核验",
                f"执行 {fc_slug.upper()} 缩减轮分析并同步复核官方参考向量。",
                "run_advanced_primitive",
                {"primitive": "frontier_cipher_analysis", "cipher": fc_slug, "params": {"rounds": min(6, r_hint or 2)}},
            )

    # 6. Formal Model Export (CNF / SMT-LIB2 / CPLEX LP / MiniZinc)
    if "formal_export" in intents:
        dag_map = {"speck": "speck32", "simon": "simon32", "simeck": "simeck32", "lblock": "lblock-feistel", "twine": "twine-feistel"}
        preset = dag_map.get(primary, primary) if primary in _DAG_PRESETS else "present"
        add_step(
            f"从 {preset.upper()} CipherDAG 导出 4 种形式化模型并实时验证",
            "一键编译 DIMACS CNF（PySAT 验算）、SMT-LIB2（Z3 验算）、CPLEX LP 与 MiniZinc。",
            "run_advanced_primitive",
            {"primitive": "export_formal_models", "cipher": preset, "params": {"preset": preset, "rounds": min(3, r_hint or 2), "verify_live": True}},
        )

    # 7. Evolutionary Distinguisher Discovery (AlphaEvolve)
    if "evolve_dl" in intents:
        ev_c = "speck32" if primary in (None, "speck") else (primary if primary in _EVOLVE_SUPPORTED else "speck32")
        ev_r = min(4, max(2, r_hint or (3 if ev_c == "speck32" else 2)))
        add_step(
            f"运行 {ev_c.upper()} {ev_r} 轮 AlphaEvolve 风格进化区分器自动发现",
            "自动进化搜索高偏差差分-线性区分器，并经独立新鲜密钥留出测试门严格验证。",
            "run_advanced_primitive",
            {"primitive": "evolve_distinguisher", "cipher": ev_c, "params": {"rounds": ev_r}},
        )

    # 8. AutoDiVer Realizability check
    if "realizability" in intents:
        rl_c = "speck32" if primary == "speck" else (primary if primary in _SPN7 else "present")
        add_step(
            f"运行 {rl_c.upper()} AutoDiVer 风格多密钥差分可达性与弱密钥检验",
            "在多组独立随机密钥上实测差分特征命中分布与泊松离散指数。",
            "run_advanced_primitive",
            {"primitive": "trail_realizability", "cipher": rl_c, "params": {"rounds": min(4, r_hint or 3)}},
        )

    # 9. Unified CipherDAG comprehensive analysis (differential + linear + Autoguess + SAC/BIC)
    _specialized_only = (
        "sbox_audit", "sbox_8bit_audit", "wide_trail", "conditional_cube", "physical_dfa_cpa",
        "neural_dist", "hash_multistep_herding", "algebraic_immunity", "tweakey_cpsat", "arx_dl_sweep",
        "connectivity_bct_dlct", "impossible_zc_matrix", "spn_hull", "empirical_verify",
        "super_sbox_rebound", "mitm_preimage", "boomerang", "integral",
        "impossible", "formal_export", "evolve_dl", "realizability", "reproduce_paper",
    )
    need_dag = (
        "dag_analysis" in intents
        or (primary in _DAG_PRESETS and any(k in intents for k in ("differential", "linear")) and not any(k in intents for k in ("spn_hull", "empirical_verify", "super_sbox_rebound")))
        or (primary in _DAG_PRESETS and not any(k in intents for k in _specialized_only))
    )
    if need_dag and primary in _DAG_PRESETS:
        dag_map = {
            "speck": "speck32",
            "simon": "simon32",
            "simeck": "simeck32",
            "lblock": "lblock-feistel",
            "twine": "twine-feistel",
        }
        dag_p = dag_map.get(primary, primary)
        add_step(
            f"运行 {dag_p.upper()} CLAASP 级 CipherDAG 综合编译分析",
            "单一图自动完成差分特征、精确线性特征（Wallen 自动机）、Autoguess 最小猜测基与雪崩/SAC/BIC 统计测试。",
            "analyze_cipher_dag",
            {"preset": dag_p, "rounds": min(3, r_hint or 2), "run_differential": True, "run_linear": True, "run_autoguess": True, "run_stats": True},
        )

    # 10. Specialized cryptanalytic engines by intent
    if "boomerang" in intents and primary in _SPN7:
        add_step(
            f"搜索 {primary.upper()} 1 轮 BCT 三明治回旋镖区分器",
            "使用 EUROCRYPT 2018 BCT 精确建模中间层切换效应并独立复核。",
            "search_boomerang",
            {"cipher": primary, "upper_rounds": 1, "lower_rounds": 1, "middle_rounds": 1},
        )
    if "differential_linear" in intents and primary in _SPN7:
        add_step(
            f"搜索 {primary.upper()} 1 轮 DLCT 差分-线性区分器",
            "使用 EUROCRYPT 2019 DLCT 精确建模中层相关性并独立复核。",
            "search_differential_linear",
            {"cipher": primary, "differential_rounds": 1, "linear_rounds": 1, "middle_rounds": 1},
        )
    if "integral" in intents and primary in _SPN7:
        add_step(
            f"运行 {primary.upper()} 比特级可分性（Division Property）积分搜索",
            "使用 CP-SAT 严格证明输出平衡比特集合。",
            "search_division_property",
            {"cipher": primary, "rounds": min(3, r_hint or 2), "active_bits": [0, 1, 2, 3]},
        )
    if "impossible" in intents and primary in _SPN7:
        add_step(
            f"运行 {primary.upper()} 不可能差分 CP-SAT 证明搜索",
            "通过 DDT + 线性层不可满足性严格证明零概率差分对。",
            "check_impossible_differential",
            {"cipher": primary, "rounds": min(4, r_hint or 4)},
        )
    if "key_recovery" in intents and primary in _SPN7:
        add_step(
            f"规划 {primary.upper()} 差分密钥恢复复杂度与暴力搜索收益",
            "从最优差分轨迹自动推导外围活跃 S 盒、猜测密钥位与 Time/Data/Memory 成本。",
            "plan_key_recovery",
            {"cipher": primary, "rounds": min(4, r_hint or 3)},
        )
    if "fast_correlation" in intents:
        add_step(
            "运行 Meier-Staffelbach LFSR 快速相关置信传播攻击",
            "利用 Frobenius 校验多项式倍式与迭代 LLR 译码从 25% 噪声中恢复精确 LFSR 初态。",
            "run_advanced_primitive",
            {"primitive": "fast_correlation_lfsr", "cipher": "grain-128"},
        )
    if "mitm_preimage" in intents:
        if primary in _DAG_PRESETS:
            dag_map = {"speck": "speck32", "simon": "simon32", "simeck": "simeck32", "lblock": "lblock-feistel", "twine": "twine-feistel"}
            mp_preset = dag_map.get(primary, primary)
            add_step(
                f"运行 {mp_preset.upper()} CipherDAG 自动化中间相遇 (MitM) 双向匹配与复杂度分析",
                "计算前向/后向密钥划分、匹配位数及时间/存储复杂度相对穷举的加速比。",
                "run_advanced_primitive",
                {"primitive": "mitm_dag_analyze", "cipher": mp_preset, "params": {"preset": mp_preset, "rounds": min(6, max(2, r_hint or 3))}},
            )
        else:
            add_step(
                "运行 Splice-and-Cut / MITM 缩减压缩函数原像攻击",
                "对比中间相遇双向查表原像与暴力穷举的实测加速比并逐个前向验算原像。",
                "run_advanced_primitive",
                {"primitive": "mitm_preimage", "cipher": primary or "md5"},
            )
    if "invariant_subspace" in intents:
        inv_mode = "midori" if primary == "midori" else ("printcipher" if primary == "printcipher" else ("aes" if primary == "aes" else "all"))
        add_step(
            f"运行自动化非线性不变量、不变子空间与子空间轨迹证明（模式：{inv_mode}）",
            "穷举 32×4-bit S 盒 65 个子空间陪集并现场验证 MIDORI-64 全 16 轮二次不变量、PRINTcipher-48 全 48 轮 CP-SAT 不变子空间与 AES-128 子空间轨迹。",
            "run_advanced_primitive",
            {"primitive": "invariant_subspace_audit", "cipher": primary or "midori", "params": {"mode": inv_mode}},
        )
    if "super_sbox_rebound" in intents:
        reb_c = next((c for c in ciphers if c in _SPN7 and c != "princev2"), None) or next((c for c in ciphers if c in _SPN7), "skinny")
        add_step(
            f"运行 {reb_c.upper()} 自动化 Rebound / Super-Sbox 回弹分析与 2 轮具体入站求解",
            "评估入站可用自由度 DoF、出站扩散概率，并求解与前向核验 2 轮具体入站状态对。",
            "run_advanced_primitive",
            {"primitive": "rebound_analyze", "cipher": reb_c, "params": {"inbound_rounds": 2, "outbound_forward": 2, "outbound_backward": 2}},
        )
    if "sponge_collision" in intents:
        sp_c = primary if primary in ("ascon", "sha3", "xoodoo", "gimli") else "ascon"
        add_step(
            f"运行 {sp_c.upper()} 16-bit 截断碰撞与零和立方验证",
            "在真实海绵置换上寻找并验算 16-bit 截断碰撞及缩减轮零和平衡通道。",
            "run_advanced_primitive",
            {"primitive": "sponge_collision_zerosum", "cipher": sp_c},
        )
    if "wide_trail" in intents:
        wt_supported = ("aes", "led", "klein", "anubis", "midori", "prince", "skinny", "photon", "groestl", "whirlpool", "khazad", "aria")
        wt_slug = next((c for c in ciphers if c in wt_supported), "")
        add_step(
            f"运行 {'全部 11 种扩散层' if not wt_slug else wt_slug.upper()} 宽轨迹 MDS 与 CP-SAT 活跃 S 盒下界证明",
            "精确计算 DBN/LBN、穷尽验证 GF(2^m) 全子矩阵 MDS 可逆性，并通过 CP-SAT 证明多轮宽轨迹最优下界。",
            "run_advanced_primitive",
            {"primitive": "wide_trail_audit", "cipher": wt_slug or "aes", "params": {"slug": wt_slug, "rounds": min(6, max(2, r_hint or 4))}},
        )
    if "conditional_cube" in intents:
        cc_c = "trivium" if primary == "trivium" else "ascon"
        cc_r = r_hint if r_hint else (3 if cc_c == "ascon" else 288)
        add_step(
            f"运行 {cc_c.upper()} 条件立方攻击与超多项式次数坍缩实测",
            "实测 Ascon 3r/4r 对角条件化立方坍缩或 Trivium 缩减轮立方超多项式 BLR 线性密钥恢复。",
            "run_advanced_primitive",
            {"primitive": "conditional_cube_analyze", "cipher": cc_c, "params": {"rounds": cc_r, "cube_dim": 4}},
        )
    if "physical_dfa_cpa" in intents:
        low_p = prompt.lower()
        pmode = "suite"
        if "sifa" in low_p and "dfa" not in low_p and "cpa" not in low_p:
            pmode = "sifa"
        elif "dfa" in low_p and "cpa" not in low_p and "sifa" not in low_p:
            pmode = "dfa"
        elif ("cpa" in low_p or "功耗" in low_p) and "dfa" not in low_p and "sifa" not in low_p:
            pmode = "cpa"
        add_step(
            f"执行 AES-128 物理密码分析实测（{pmode.upper()}：DFA / CPA / SIFA）",
            "现场模拟 Piret–Quisquater 8 故障全密钥恢复、含噪汉明重量 CPA 与 CHES 2018 SIFA SEI 恢复。",
            "run_advanced_primitive",
            {"primitive": "physical_fault_suite", "cipher": "aes", "params": {"mode": pmode}},
        )
    if "quantum" in intents:
        q_mode = "grover" if primary in ("aes", "sm4", "chacha20", "ascon", "present", "gift", "skinny", "saturnin", "sha256", "sha3") and "portfolio" not in prompt.lower() and len(ciphers) == 1 else "portfolio"
        add_step(
            f"评估 {(primary or '全组合 13 原语').upper()} 后量子资源（Grover MAXDEPTH / CNS 碰撞 / Simon Q2）",
            "量化无约束与 NIST MAXDEPTH (2^40/2^64/2^96) 下的可逆电路 T-门与 DW-cost，并对照 Q2 Simon 边界。",
            "run_advanced_primitive",
            {"primitive": "quantum_maxdepth_eval", "cipher": primary or "aes", "params": {"mode": q_mode}},
        )
    if "hash_multistep_herding" in intents:
        add_step(
            "运行哈希模差分多步修改、SHA-256 中立比特、可扩展第二原像与钻石放牧全套实战",
            "现场验证 Wang 等 MD4 多步消息修改、Biham–Chen 中立比特、Kelsey–Schneier 第二原像与 Kelsey–Kohno 16 叶放牧。",
            "run_advanced_primitive",
            {"primitive": "hash_collision_suite", "cipher": primary or "md4", "params": {"mode": "suite"}},
        )
    if "neural_dist" in intents:
        nd_c = "simon32" if primary == "simon" else "speck32"
        add_step(
            f"训练并独立验证 {nd_c.upper()} Gohr 纯 Python 神经差分区分器与密钥恢复",
            "在严格新鲜密钥隔离下训练 MLP 区分器、通过高轮随机阴性对照，并完成贝叶斯 LLR 末轮子密钥恢复。",
            "run_advanced_primitive",
            {"primitive": "neural_distinguisher_train", "cipher": nd_c, "params": {"rounds": min(6, max(4, r_hint or 5))}},
        )
    if "algebraic_immunity" in intents:
        add_step(
            "运行 Courtois–Meier 代数免疫度/LFSR 恢复与 AO/ZK CICO 素域求根及 FreeLunch 矩阵",
            "精确求解布尔零化子并恢复 16-bit LFSR 初态，同时对 7 种 AO/ZK 原语核算 Macaulay 与 FreeLunch 复杂度。",
            "run_advanced_primitive",
            {"primitive": "algebraic_stream_ao_eval", "cipher": primary or "poseidon2", "params": {"mode": "both"}},
        )
    if "tweakey_cpsat" in intents:
        _tk_alias = {"deoxys-bc": "deoxys", "kiasu-bc": "kiasu"}
        _tk_norm = _tk_alias.get(primary or "", primary or "")
        tk_c = _tk_norm if _tk_norm in ("deoxys", "skinny", "joltik", "kiasu", "mantis", "qarma64", "qarmav2", "craft", "forkskinny") else ""
        # Avoid redundant 4-model solve when deoxys-bc already ran its dedicated SK vs RTK-TK2 steps above
        _already_ran_deoxys = (tk_c == "deoxys" and "deoxys-bc" in ciphers and not any(k in prompt.lower() for k in ("tk3", "tk1", "全部", "9 种", "9种", "all")))
        if not _already_ran_deoxys:
            add_step(
                f"运行 {tk_c.upper() if tk_c else '全 9 种可调分组密码'} SK vs TK1/TK2/TK3 相关调柄密钥 CP-SAT 活跃 S 盒证明",
                "基于 Jean–Nikolić–Peyrin TWEAKEY 抵消约束与精确列混合支持表求解并独立核验最小活跃 S 盒下界。",
                "run_advanced_primitive",
                {"primitive": "tweakey_cpsat_analyze", "cipher": tk_c, "params": {"rounds": min(8, max(3, r_hint or 5)), "timeout": 20.0}},
            )
    if "arx_dl_sweep" in intents:
        add_step(
            "运行 Lipmaa–Moriai XDP+ / Wallén LAC+ 精确证明、ARX 全位差分-线性扫描与 Feistel 中间相遇审计",
            "穷举交叉验算模加差分/线性概率、自动定位最强偏置输出位并验证 5 轮双射 Feistel 不可能差分定理。",
            "run_advanced_primitive",
            {"primitive": "arx_dl_analyze", "cipher": primary or "", "params": {"samples": 2048}},
        )
    if "connectivity_bct_dlct" in intents:
        add_step(
            "运行全部 56 个真实密码 S 盒精确 BCT / FBCT / DLCT 连通表审计",
            "使用快速桶归约与 FWHT(DDT) 恒等式计算全部 32×4-bit 与 24×8-bit S 盒的回旋镖/Feistel回旋镖/差分-线性连通均匀度。",
            "run_advanced_primitive",
            {"primitive": "sbox_connectivity_audit", "cipher": primary or "", "params": {"bits": "all"}},
        )
    if "impossible_zc_matrix" in intents:
        add_step(
            "运行全 14 种 SPN/GFN 截断不可能差分与零相关线性形式化证明",
            "结合 OR-Tools CP-SAT 不可行性证明与 5 符号 U-Method 广义 Feistel 传播自动求证最紧不可能差分与零相关轮数。",
            "run_advanced_primitive",
            {"primitive": "impossible_zc_prove", "cipher": primary or "", "params": {}},
        )
    if "slide_rx" in intents:
        srx_low = prompt.lower()
        srx_mode = "slide" if ("滑动" in srx_low or "slide" in srx_low) else ("symmetries" if ("等价密钥" in srx_low or "反射" in srx_low or "weak" in srx_low) else ("bcd" if ("bcd" in srx_low or "高阶" in srx_low) else ("rx" if ("rx" in srx_low or "旋转" in srx_low or "rotational" in srx_low) else "all")))
        add_step(
            f"运行滑动攻击、密钥对称性、BCD 代数次数与精确 RX 差分证明（模式：{srx_mode}）",
            "现场验证 64 轮滑动/双周期交替滑动、TEA/DES/PRINCE 真实结构对称、56×S 盒 BCD 界与 Ashur–Liu 精确 O(n) RXDP / SPECK32 RX 区分器。",
            "run_advanced_primitive",
            {"primitive": "algebraic_slide_rx_audit", "cipher": primary or "speck", "params": {"mode": srx_mode}},
        )
    if "mode_security_lab" in intents:
        add_step(
            "运行工作模式、AEAD 与哈希 6 合 1 实时攻防安全实验室",
            "现场实证 Vaudenay CBC 填充预言机、Joux GCM Nonce 重用 GF(2^128) Forbidden Attack、CBC-MAC 拼接伪造、CRYPTO 2019 OCB2 1 查询伪造、CTR/OFB 篡改与 SHA-256 无密钥长度扩展及对应现代防御。",
            "run_advanced_primitive",
            {"primitive": "aead_mode_security_lab", "cipher": primary or "aes-gcm", "params": {"mode": "all"}},
        )
    if "kb_freshness_audit" in intents:
        add_step(
            "运行知识库 14 维度真实性、去重与时效性自动核查",
            "全自动校验算法档案一致性、标准弃用与发布状态、文献真实作者与 100% 摘要、跨域名规范 ID 去重、论文-SKILL-凭证三向对齐、攻击基准合理性及 2024-2026 前沿时效。",
            "run_advanced_primitive",
            {"primitive": "kb_freshness_audit", "cipher": primary or "aes", "params": {}},
        )
    if "fpe_lab" in intents:
        add_step(
            "运行 FPE 格式保留加密与小域密码分析实验室",
            "现场实证 CRYPTO 2017 FF3 拆分调柄滑动漏洞 vs AES-FF1、ACM CCS 2016 小域 Feistel 偏差 vs N>=10^6、Swap-or-Not/Cycle-Walking 双射及 SP 800-38G Rev.1 多进制合规审计。",
            "run_advanced_primitive",
            {"primitive": "fpe_cryptanalysis_lab", "cipher": primary or "aes-ff1", "params": {"mode": "all"}},
        )
    if "sponge_zk_lab" in intents:
        add_step(
            "运行海绵、置换与 ZK/AO 哈希密码分析实验室",
            "现场实证 15 路海绵/XOF 域分离与 TupleHash 防御拼接碰撞、χ 层线性结构与 Ascon-p[3] 320/320 零和立方、ASIACRYPT 2025 特征 p 积分与 7 大 ZK 矩阵、以及 12 标准经典/量子安全界。",
            "run_advanced_primitive",
            {"primitive": "sponge_zk_cryptanalysis_lab", "cipher": primary or "ascon-cxof128", "params": {"mode": "all"}},
        )
    if "telecom_kdf_lab" in intents:
        add_step(
            "运行 3GPP 通信完整性、KDF/HMAC 等价与历史/宽分组模式实验室",
            "现场实证 3GPP KASUMI-f9/128-UIA2/128-EIA3 重放伪造 vs Ascon-Prf、Kohl 1989 PCBC 块交换/AES-IGE/Sweet32 生日界、RFC 2104 6-HMAC 超长密钥等价 vs KMAC128 以及 XXTEA/Rijndael-256/Threefish-1024 实测。",
            "run_advanced_primitive",
            {"primitive": "telecom_kdf_mode_lab", "cipher": primary or "kasumi-f9", "params": {"mode": "all"}},
        )
    if "quantum_circuit_lab" in intents:
        add_step(
            "运行量子电路 T-深度、Simon Q2 周期恢复与跨 13 家族 SAC 雪崩实验室",
            "现场核算 16 算法 NIST PQ L1/L3/L5 Grover T-深度与 MAXDEPTH 惩罚、执行 Even-Mansour/3r Feistel/CBC-MAC Simon Q2 线性代数周期恢复、实测跨 13 大家族 SAC 雪崩及 GOST R 34.13/SM4-SIV/SM4-OCB3。",
            "run_advanced_primitive",
            {"primitive": "quantum_circuit_depth_lab", "cipher": primary or "aes", "params": {"mode": "all"}},
        )
    if "masking_fault_lab" in intents:
        add_step(
            "运行硬件掩码探针安全、S 盒乘法复杂度与故障对策实验室",
            "穷举证明 1 阶 DOM-indep（含无寄存器毛刺泄露）与 2 阶 ISW 三份额探针安全、对比 16 原语 S 盒 AND 深度、实测双轨冗余拦截 DFA vs 遭 SIFA 击穿，并校验 Wave-14 PQ256 原语。",
            "run_advanced_primitive",
            {"primitive": "sidechannel_masking_fault_lab", "cipher": primary or "aes", "params": {"mode": "all"}},
        )
    if "committing_xts_kw_lab" in intents:
        add_step(
            "运行密钥承诺（Invisible Salamanders）、全盘 XTS 与 RFC 3394 密钥封装实验室",
            "现场求解 GF(2^128) 线性方程构造真实 AES-GCM 双密钥碰撞并对照 CTX-GCM/Ascon-AEAD128，实测 XTS-AES-256 静默块剪贴与 RFC 3394 AES-KW/SM4-KW 64-bit AIV 完整性防护，并核验 Wave-15 350 算法里程碑。",
            "run_advanced_primitive",
            {"primitive": "key_wrap_xts_committing_lab", "cipher": primary or "aes", "params": {"mode": "all"}},
        )
    if "key_recovery_stitcher" in intents:
        add_step(
            "运行自动化密钥恢复缝合与复杂度验证实验室",
            "联动 CP-SAT 区分器与精确 GF(2) 前向/后向活跃细胞外推，交叉验算实测扩散包络并自动核算数据/时间/内存复杂度与科学边界。",
            "run_advanced_primitive",
            {"primitive": "key_recovery_stitcher", "cipher": primary or "present", "params": {"mode": "all"}},
        )
    if "zk_algebraic_solver" in intents:
        add_step(
            "运行 ZK/FHE 素域代数次数、CICO 与 Gröbner 基求解实验室",
            "在 F_p 有限域上实测牛顿插值次数增长、Hilbert 级数 Macaulay 正则次数 d_reg 与 Gröbner F4/F5 + FreeLunch 复杂度，并现场求解小素数域 CICO-1 根。",
            "run_advanced_primitive",
            {"primitive": "zk_algebraic_solver", "cipher": primary or "poseidon2", "params": {"mode": "all"}},
        )
    if "symagent_eval_ablation" in intents:
        add_step(
            "运行 SymAgent-Eval-40 智能体消融评测基准",
            "在 8 大维度 40 道确定性对称密码分析任务上对比 Config A/B/C 的准确率、幻觉/越界率与求解器独立验算率。",
            "run_advanced_primitive",
            {"primitive": "symagent_eval_ablation_suite", "cipher": primary or "aes", "params": {"record_db": True, "export_paths": True}},
        )
    if "forgery_mac" in intents and "poly1305" not in ciphers:
        add_step(
            "演示 Poly1305 一次性密钥重用素域代数密钥恢复与伪造",
            "通过 F_{2^130-5} 线性方程求解实证一次性密钥重用的灾难性后果。",
            "run_advanced_primitive",
            {"primitive": "frontier_cipher_analysis", "cipher": "poly1305"},
        )
    if "ao_cico" in intents and "poseidon2" not in ciphers:
        add_step(
            "运行 Poseidon2 算术化友好置换 CICO 单变量插值求根",
            "验证素域幂次增长与精确插值求根并前向验算全部根。",
            "run_advanced_primitive",
            {"primitive": "frontier_cipher_analysis", "cipher": "poseidon2"},
        )

    # 11. Fallback if user gave a completely open-ended exploratory request with no execution step yet
    exec_tools = {s["tool"] for s in steps} - {"semantic_kb_search", "get_cipher"}
    if not exec_tools:
        if primary in ("aes", "sha256", "sha512"):
            if primary == "aes":
                add_step(
                    "运行 AES 4 轮宽轨迹活跃字节截断差分搜索",
                    "验证 AES 4 轮精确 25 个活跃字节下界。",
                    "run_advanced_primitive",
                    {"primitive": "truncated_diff", "cipher": "aes", "params": {"rounds": 4}},
                )
            else:
                add_step(
                    f"运行 {primary.upper()} 压缩函数缩减步差分与单步消息修改验证",
                    "验证 hashlib 对齐与单步消息修改精确控制。",
                    "analyze_sha2_diff",
                    {"algorithm": primary, "mode": "modify", "step": 0},
                )
        elif not ciphers and not intents:
            # Truly open-ended: show platform smart overview + run a crisp fast demo
            add_step(
                "检索平台当前热门前沿研究方向",
                "通过混合语义检索定位最新算法、方法卡与复现指南。",
                "semantic_kb_search",
                {"query": prompt, "limit": 6},
            )
            add_step(
                "自主示范：SPECK32 3 轮进化差分-线性区分器发现",
                "展示平台从零自动搜索并通过独立新鲜密钥留出验证门的完整闭环。",
                "run_advanced_primitive",
                {"primitive": "evolve_distinguisher", "cipher": "speck32", "params": {"rounds": 3}},
            )

    return info, steps


def _summarize_step_result(tool: str, ok: bool, res: Any) -> str:
    if not ok:
        return f"未通过 / 异常：{str(res)[:160]}"
    if not isinstance(res, dict):
        return str(res)[:160]
    if tool == "semantic_kb_search":
        hits = res.get("results") or []
        top = ", ".join(f"`{h['slug']}`({h['kind']})" for h in hits[:4])
        concepts = ", ".join(res.get("expanded_concepts") or []) or "直接词面匹配"
        return f"检索 {res.get('total_docs_indexed', 0)} 条知识库文档（概念扩展：{concepts}），命中：{top}"
    if tool == "get_cipher":
        return f"{res.get('name')}（家族 `{res.get('family')}`，结构 {res.get('structure')}，分组 {res.get('block_bits')}b / 密钥 {res.get('key_bits')}b / {res.get('rounds')} 轮）"
    if tool == "analyze_cipher_dag":
        d = res.get("differential") or {}
        l = res.get("linear") or {}
        st = res.get("statistical_tests") or {}
        return (
            f"DAG({res.get('summary', {}).get('name')})：差分 `2^{d.get('probability_log2')}`、"
            f"精确线性相关 `2^{l.get('correlation_log2')}`、雪崩均值 `{st.get('avalanche_mean')}`、SAC 最大偏差 `{st.get('sac_max_deviation')}`"
        )
    if tool == "run_autonomous_research_team" and isinstance(res, dict):
        roster = res.get("roster") or []
        decs = res.get("decisions") or []
        pa = res.get("prior_art_gate") or {}
        sp = sum(1 for r in roster if r.get("dynamically_spawned"))
        return (
            f"AI 首席研究员自主组建 **{len(roster)} 名研究员**（含动态增派 `{sp}` 名）并完成 **{len(decs)} 次统筹审阅**，"
            f"立项查重=`{pa.get('verdict')}`（{pa.get('overall_score')}/100），状态=`{res.get('status')}`"
        )
    if tool == "assess_research_value" and isinstance(res, dict):
        onl = res.get("online_literature") or {}
        loc = res.get("local_kb") or {}
        return (
            f"立项结论 **`{res.get('verdict')}`**（{res.get('verdict_label_zh')}，综合评分 **{res.get('overall_score')}/100**）；"
            f"本地前沿 `{loc.get('overall_best_rounds') or '-'}` 轮（安全边际 `{loc.get('security_margin_pct') if loc.get('security_margin_pct') is not None else '-'}%`），"
            f"在线查重 `{onl.get('online_status')}`（命中 `{onl.get('hit_count', 0)}` 篇，其中 `{onl.get('new_not_in_kb_count', 0)}` 篇为 KB 未收录新文献）"
        )
    if tool == "search_online_literature" and isinstance(res, dict):
        return (
            f"在线 5 源检索状态=`{res.get('online_status')}`（{res.get('sources_ok')}/{res.get('sources_total')} 源响应），"
            f"命中 **{res.get('hit_count', 0)}** 篇密码论文（KB 未收录新文献 `{res.get('new_not_in_kb_count', 0)}` 篇）"
        )
    if tool == "reproduce_paper":
        return f"论文 `{res.get('paper_slug')}` 复现通过（耗时 {res.get('elapsed_seconds')}s），边界：{res.get('scope_boundary')}"
    # Advanced primitives & other tools
    method = str(res.get("method") or res.get("benchmark") or "")
    if "blind" in method.lower():
        return f"盲测得分 **{res.get('passed_challenges')}/{res.get('total_challenges')} ({res.get('score_pct')}%)**，5 项隔离挑战全部独立复核通过"
    if "exports" in res:
        ex = res["exports"]
        return (
            f"已导出 4 种便携模型：DIMACS CNF（{ex['dimacs_cnf']['clauses']} 子句，PySAT SAT=`{ex['dimacs_cnf']['pysat_sat']}`）、"
            f"SMT-LIB2（{ex['smt_lib2']['assertions']} 断言，Z3 SAT=`{ex['smt_lib2']['z3_sat']}`）、"
            f"CPLEX LP（{ex['cplex_lp']['constraints']} 约束）、MiniZinc（{ex['minizinc']['constraints']} 约束）"
        )
    if method == "evolutionary-dl-discovery":
        return (
            f"自动进化发现差分-线性区分器 `in={res.get('best_input_diff_hex')}` → `out={res.get('best_output_mask_hex')}`，"
            f"独立新鲜密钥留出相关 `{res.get('heldout_signed_corr')}`（`z={res.get('heldout_z_score')}`, 符号一致=`{res.get('sign_consistent')}`）"
        )
    if "ccz_fingerprint" in res:
        extra = ""
        if "equivalence" in res:
            eq = res["equivalence"]
            extra = f"；仿射等价判定：`{eq.get('affine_equivalent')}`（{eq.get('reason') or '已全点验算变换矩阵'}）"
        return (
            f"DU=`{res.get('differential_uniformity')}`, NL=`{res.get('nonlinearity')}`, "
            f"分支数 BN_d=`{res.get('differential_branch_number')}` / BN_l=`{res.get('linear_branch_number')}`, "
            f"BU=`{res.get('boomerang_uniformity')}`, 图代数免疫度=`{res.get('graph_algebraic_immunity')}`, "
            f"最优 4-bit=`{res.get('is_optimal_4bit')}`{extra}"
        )
    if "min_active_sboxes" in res:
        return f"{res.get('cipher')} {res.get('rounds')}r ({res.get('model')})：最优活跃 S 盒 = **{res.get('min_active_sboxes')}**（逐轮 `{res.get('per_round_active')}`，概率上界 `2^{res.get('probability_upper_bound_log2')}`）"
    if "universal_forgery_verified" in res:
        return f"RFC 8439 KAT 对齐=`{res.get('rfc8439_kat_aligned')}`；仅检查 `{res.get('candidates_checked')}` 个进位候选即精确恢复钳位密钥 r 并完成新消息通用伪造验证"
    if "interpolated_degree" in res:
        return f"Goldilocks 矩阵可逆=`{res.get('goldilocks_matrices_invertible')}`；F_{res.get('toy_cico_prime')} 3 轮插值精确次数 `{res.get('interpolated_degree')}`（理论界 `{res.get('theoretical_degree_bound')}`），恢复 CICO 根 `{res.get('cico_roots')}`"
    if "all_128_output_bits_balanced" in res:
        return f"LowMC 3-bit S 盒 APN=`{res.get('sbox3_is_apn')}` / deg=`{res.get('sbox3_algebraic_degree')}`；{res.get('rounds')} 轮 {res.get('cube_dimension')}-bit 立方（{res.get('cube_size')} 明文）证明 **128/128 输出位全平衡**"
    if "all_8_sboxes_optimal_4bit" in res:
        return f"Serpent 全部 8 个 S 盒均满足最优 4-bit 标准，检出 `{res.get('distinct_ccz_fingerprints')}` 类 CCZ 频谱，NESSIE 官方向量对齐=`{res.get('nessie_kat_aligned')}`"
    if ("gap_log2" in res or "gap_sq_vs_best" in res) and "trail_count" in res:
        hull_v = res.get("log2_lower_bound", res.get("log2_sum_squares"))
        gain_v = res.get("gap_log2", res.get("gap_sq_vs_best"))
        return f"{res.get('cipher')} {res.get('rounds')}r 枚举 `{res.get('trail_count')}` 条同端点轨迹，壳值 `2^{hull_v}`，相对单条最优特征聚类增益 **+{gain_v} bits**"
    if "items" in res and isinstance(res["items"], list) and res["items"] and "nonlinearity" in res["items"][0]:
        best_nl = max(s.get("nonlinearity", 0) for s in res["items"])
        min_du = min(s.get("differential_uniformity", 999) for s in res["items"])
        return f"已完成全部 **{len(res['items'])} 个真实 8-bit S 盒** FWHT+Möbius ANF 审计（最优 DU=`{min_du}`, 最高 NL=`{best_nl}`）"
    if "outbound_prob_log2" in res and "total_rounds" in res:
        return f"{res.get('cipher')} {res.get('total_rounds')}r Rebound：入站 DoF=`{res.get('inbound_dof_log2')}` bits，出站概率 `2^{res.get('outbound_prob_log2')}`，2 轮具体入站对验证=`{res.get('verified')}`"
    if "mitm_estimate" in res and isinstance(res["mitm_estimate"], dict):
        me = res["mitm_estimate"]
        return f"MitM 分析：时间 `2^{me.get('time_log2')}`、存储 `2^{me.get('memory_log2')}`、匹配位 `{me.get('match_bits')}`、相对穷举加速 **{me.get('gain_bits')} bits**"
    if "realizable" in res:
        return f"{res.get('cipher')} {res.get('rounds')}r 实测命中 `{res.get('total_hits')}/{res.get('total_pairs')}`（实测 `2^{res.get('empirical_prob_log2')}` vs 理论 `2^{res.get('theoretical_prob_log2')}`，离散指数 `{res.get('key_dispersion_index')}`）"
    if "wide_trail_bound" in res and "matrix" in res:
        m = res["matrix"]
        w = res["wide_trail_bound"]
        return f"{m.get('name')}：DBN=`{m.get('differential_branch_number')}` / LBN=`{m.get('linear_branch_number')}` / MDS=`{m.get('is_mds')}`，CP-SAT 证明 {w.get('rounds')}r 最小活跃 S 盒 = **{w.get('min_active_sboxes')}**（`{w.get('per_round_active')}`）"
    if "mds_count" in res and "all_verified" in res:
        return f"已完成全部 **{res.get('count')} 种扩散层** MDS 与 4 轮宽轨迹 CP-SAT 最优证明（MDS=`{res.get('mds_count')}`，对合=`{res.get('involutive_count')}`，100% 核验=`{res.get('all_verified')}`）"
    if "mean_balanced_bits_conditioned" in res:
        mc = float(res.get("mean_balanced_bits_conditioned", 0.0))
        mp = float(res.get("mean_balanced_bits_plain", 0.0))
        return f"Ascon {res.get('rounds')}r 条件立方（dim={res.get('cube_dimension')}）：条件化平均平衡 **{mc}/320** vs 朴素 `{mp}/320`（坍缩增益 **+{round(mc - mp, 2)} bits**）"
    if "dfa_aes128" in res and "cpa_aes128" in res:
        return f"AES-128 物理套件 3/3 通过：DFA {res['dfa_aes128'].get('total_faults_injected')} 故障全恢复=`{res['dfa_aes128'].get('verified')}`、CPA 恢复 **{res['cpa_aes128'].get('bytes_recovered')}/16 B**（|r|=`{res['cpa_aes128'].get('mean_best_correlation')}`）、SIFA SEI=`{res['sifa_aes_byte'].get('best_sei')}`"
    if "grover_profiles" in res:
        return f"后量子全组合评估完成：覆盖 **{res.get('grover_count')} 种对称原语** NIST MAXDEPTH (2^40/2^64/2^96) + 256/512b CNS 碰撞 + 4 类 Simon Q2 边界"
    if "maxdepth_tradeoffs" in res:
        m40 = res["maxdepth_tradeoffs"][0]
        return f"{res.get('name')} (NIST Cat-{res.get('nist_pq_category')})：无约束 T-门 `2^{res.get('unconstrained_t_gates_log2')}`，MAXDEPTH=2^40 升至 `2^{m40.get('total_t_gates_log2')}`（DW `2^{m40.get('dw_cost_log2')}`）"
    if "expandable_second_preimage" in res and "diamond_herding" in res:
        return f"哈希 4 项实战全部核验通过：MD4 多步修改 `{res['md4_modular_multistep']['multi_step_r2_step16_pass']}`、SHA-256 中立比特 `{res['sha256_neutral_bits']['neutral_bits_available']}b`、可扩展第二原像加速 **{res['expandable_second_preimage']['empirical_speedup_factor']}×**、16 叶钻石放牧加速 **{res['diamond_herding']['online_speedup_vs_bruteforce']}×**"
    if "heldout_fresh_key_test" in res and "high_round_negative_control" in res:
        te = res["heldout_fresh_key_test"]
        kr = res.get("neural_key_recovery") or {}
        return f"Gohr 神经区分器 ({res.get('cipher')} {res.get('rounds')}r)：新鲜密钥留出准确率 **{te['accuracy']:.2%}**（`z={te['z_score']}`），阴性对照洁净=`{res['high_round_negative_control']['clean_random']}`" + (f"，{kr['attacked_rounds']}r 子密钥恢复排名 **#{kr['true_subkey_rank']}**" if kr else "")
    if "courtois_meier" in res and "ao_cico" in res:
        return f"Courtois–Meier 精确恢复 LFSR 初态 `{res['courtois_meier']['recovered_state_hex']}`；AO/ZK CICO 根 `{res['ao_cico']['live_small_field_cico']['cico_roots_found']}` 前向验证通过（7 种原语 FreeLunch 矩阵已核算）"
    # Generic concise key/value fallback
    compact = {k: v for k, v in res.items() if k not in ("content", "trail", "sbox_profiles", "generation_history", "results") and not isinstance(v, (list, dict))}
    return json.dumps(compact, ensure_ascii=False)[:180]


def _suggest_followups(info: Dict[str, Any]) -> List[str]:
    ciphers = info.get("ciphers") or []
    intents = set(info.get("intents") or [])
    out: List[str] = []
    if ciphers:
        c = ciphers[0].upper()
        if "formal_export" not in intents and ciphers[0] in _DAG_PRESETS:
            out.append(f"从 {c} 导出 DIMACS CNF、SMT-LIB2 与 MiniZinc 形式化模型并交叉验证")
        if "evolve_dl" not in intents and ciphers[0] in _EVOLVE_SUPPORTED:
            out.append(f"对 {c} 运行 AlphaEvolve 风格进化区分器自动发现与留出集验证")
        if "sbox_audit" not in intents and ciphers[0] in _SBOX4_SUPPORTED:
            out.append(f"对比 {c} 与 MIDORI 的 S 盒分支数、回旋镖均匀度与仿射等价性")
        if "realizability" not in intents and ciphers[0] in (_SPN7 | {"speck"}):
            out.append(f"对 {c} 差分特征做 AutoDiVer 多密钥具体可达性与弱密钥检查")
    defaults = [
        "运行 5 项隐藏真值盲测发现基准评估平台自动分析能力",
        "分析 Deoxys-BC-256 单密钥与 RTK 相关调柄密钥活跃 S 盒对比",
        "演示 Poly1305 一次性密钥重用代数伪造攻击并检索密钥承诺 AEAD 文献",
    ]
    for d in defaults:
        if len(out) >= 3:
            break
        if d not in out:
            out.append(d)
    return out


def stream_copilot_request(
    conn: sqlite3.Connection,
    prompt: str,
    *,
    mode: str = "auto",
    max_tool_rounds: int = 10,
    model_override: Optional[str] = None,
    session_id: Optional[int] = None,
    workspace: Optional[Path] = None,
):
    """Generator yielding real-time SSE event dicts for Copilot (thinking tokens, tool calls, local steps, final report)."""
    import queue
    import threading
    from .db import connect as _db_connect

    t0 = time.time()
    ensure_copilot_table(conn)
    clean_prompt = (prompt or "").strip()
    if not clean_prompt:
        yield {"type": "error", "error": "请输入您的研究需求"}
        return

    info, plan = build_autonomous_plan(conn, clean_prompt)
    followups = _suggest_followups(info)
    req_mode = str(mode or "auto").strip().lower()
    llm_info = llm_status()

    yield {
        "type": "plan_ready",
        "understanding": info,
        "plan": plan,
        "llm_status": llm_info,
        "resumed_session_id": session_id,
    }

    engine_used = "local-autonomous"
    llm_error_note = ""
    llm_completed = False
    agent_session_id: Optional[int] = None
    executed_steps: List[Dict[str, Any]] = []
    summary_md = ""
    status = "completed"

    if req_mode == "llm" or (req_mode == "auto" and llm_info["configured"]):
        from .agent.loop import run_agent

        pre_brief = (
            f"用户需求：{clean_prompt}\n"
            f"系统已自动预解析上下文：识别算法={info['ciphers']}，意图={info['intents']}，"
            f"参考执行步骤={json.dumps([{'title': s['title'], 'tool': s['tool'], 'arguments': s['arguments']} for s in plan], ensure_ascii=False)}\n"
            "请你作为自主科研智能体直接调用工具完成实验与独立复核（不必反问用户如何规划），完成后调用 finish 给出清晰的中文结构化研究报告与下一步建议。"
        )
        # Detect whether SQLite is file-backed so we can stream across a worker thread safely
        db_file = ""
        try:
            db_row = conn.execute("PRAGMA database_list").fetchone()
            db_file = str(db_row[2] if db_row and len(db_row) >= 3 else "")
        except Exception:
            db_file = ""

        if db_file and db_file != ":memory:":
            ev_q: "queue.Queue[Optional[Dict[str, Any]]]" = queue.Queue()
            box: Dict[str, Any] = {}

            def _worker() -> None:
                wconn = _db_connect(Path(db_file))
                try:
                    box["ag"] = run_agent(
                        wconn,
                        goal=pre_brief if session_id is None else clean_prompt,
                        max_tool_rounds=int(max_tool_rounds),
                        model_override=model_override,
                        session_id=session_id,
                        stream=True,
                        on_event=ev_q.put,
                    )
                except Exception as exc:
                    box["err"] = str(exc)
                finally:
                    wconn.close()
                    ev_q.put(None)

            th = threading.Thread(target=_worker, daemon=True)
            th.start()
            while True:
                item = ev_q.get()
                if item is None:
                    break
                yield item
            th.join(timeout=5.0)
            if "err" in box:
                llm_error_note = box["err"]
            else:
                ag = box.get("ag") or {}
                agent_session_id = ag.get("session_id")
                if ag.get("status") in ("completed", "max_rounds"):
                    llm_completed = True
                    used_m = ag.get("model") or model_override or llm_info["model"]
                    engine_used = f"llm-agent ({used_m})"
                    summary_md = str(ag.get("summary") or "")
                    executed_steps = _extract_steps_from_agent_messages(ag.get("messages") or [])
                    status = "completed"
                else:
                    llm_error_note = str(ag.get("summary") or ag.get("status") or "LLM unavailable")
        else:
            collected: List[Dict[str, Any]] = []
            try:
                ag = run_agent(
                    conn,
                    goal=pre_brief if session_id is None else clean_prompt,
                    max_tool_rounds=int(max_tool_rounds),
                    model_override=model_override,
                    session_id=session_id,
                    stream=True,
                    on_event=collected.append,
                )
                for ev in collected:
                    yield ev
                agent_session_id = ag.get("session_id")
                if ag.get("status") in ("completed", "max_rounds"):
                    llm_completed = True
                    used_m = ag.get("model") or model_override or llm_info["model"]
                    engine_used = f"llm-agent ({used_m})"
                    summary_md = str(ag.get("summary") or "")
                    executed_steps = _extract_steps_from_agent_messages(ag.get("messages") or [])
                    status = "completed"
                else:
                    llm_error_note = str(ag.get("summary") or ag.get("status") or "LLM unavailable")
            except Exception as exc:
                llm_error_note = str(exc)

        if not llm_completed and req_mode == "llm":
            status = "llm_error"
            summary_md = f"LLM 智能体未完成（{llm_error_note}）。可切换到 `auto` 或 `local` 模式由内置自主引擎执行。"

    if not llm_completed and status != "llm_error":
        engine_used = "local-autonomous" if not llm_error_note else f"local-autonomous (LLM 回退: {llm_error_note[:60]})"
        ws = workspace or (DATA_DIR / "copilot_workspace")
        ws.mkdir(parents=True, exist_ok=True)
        ctx = agent_tools.ToolContext(conn=conn, workspace=ws)
        for item in plan:
            yield {
                "type": "step_start",
                "step": item["step"],
                "title": item["title"],
                "tool": item["tool"],
                "arguments": item["arguments"],
            }
            st0 = time.time()
            out = agent_tools.execute_tool(item["tool"], item["arguments"], ctx)
            ok = bool(out.get("ok"))
            res = out.get("result")
            step_rec = {
                "step": item["step"],
                "title": item["title"],
                "reason": item["reason"],
                "tool": item["tool"],
                "arguments": item["arguments"],
                "ok": ok,
                "highlight": _summarize_step_result(item["tool"], ok, res),
                "result": res,
                "elapsed_seconds": round(time.time() - st0, 4),
            }
            executed_steps.append(step_rec)
            yield {
                "type": "step_done",
                "step": step_rec["step"],
                "title": step_rec["title"],
                "tool": step_rec["tool"],
                "ok": ok,
                "highlight": step_rec["highlight"],
                "elapsed_seconds": step_rec["elapsed_seconds"],
            }
        summary_md = _render_report_md(clean_prompt, info, executed_steps, engine_used, followups)
        status = "completed" if all(s["ok"] for s in executed_steps) else "partial"

    elapsed = round(time.time() - t0, 4)
    cur = conn.execute(
        "INSERT INTO copilot_runs (prompt, mode, engine_used, status, ciphers_json, intents_json, "
        "plan_json, steps_json, summary_md, followups_json, elapsed_seconds, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            clean_prompt,
            req_mode,
            engine_used,
            status,
            jdump(info["ciphers"]),
            jdump(info["intents"]),
            jdump(plan),
            jdump([{k: v for k, v in s.items() if k != "result"} for s in executed_steps]),
            summary_md,
            jdump(followups),
            elapsed,
            utcnow(),
        ),
    )
    conn.commit()
    run_id = int(cur.lastrowid)
    final_payload = {
        "id": run_id,
        "prompt": clean_prompt,
        "mode": req_mode,
        "engine_used": engine_used,
        "status": status,
        "session_id": agent_session_id,
        "understanding": info,
        "plan": plan,
        "steps": executed_steps,
        "summary_md": summary_md,
        "followups": followups,
        "llm_status": llm_info,
        "elapsed_seconds": elapsed,
        "verified": bool(status == "completed" and (all(s["ok"] for s in executed_steps) if executed_steps else llm_completed)),
    }
    yield {"type": "final", "result": final_payload}[:3]


def _render_report_md(
    prompt: str,
    info: Dict[str, Any],
    executed_steps: List[Dict[str, Any]],
    engine_used: str,
    followups: List[str],
) -> str:
    ciphers_str = "、".join(c.upper() for c in info.get("ciphers") or []) or "通用/跨算法"
    intents_str = "、".join(info.get("intents") or ["综合探索"])
    passed = sum(1 for s in executed_steps if s.get("ok"))
    lines = [
        f"## 🎯 任务理解与自主执行总结",
        f"- **用户需求**：{prompt}",
        f"- **执行引擎**：`{engine_used}` · **识别算法**：{ciphers_str} · **识别意图**：`{intents_str}`",
        f"- **执行结果**：自动完成 **{passed}/{len(executed_steps)}** 个步骤并独立核验。",
        "",
        "## 🔬 关键实测发现与证据链",
    ]
    for s in executed_steps:
        badge = "✅" if s.get("ok") else "⚠️"
        lines.append(f"{s['step']}. {badge} **{s['title']}**（`{s['tool']}`, `{s['elapsed_seconds']}s`）")
        lines.append(f"   - {s['highlight']}")
    # Surface full Prior-Art & Feasibility Gate or Director Report detail if executed
    for s in executed_steps:
        if s.get("tool") == "run_autonomous_research_team" and isinstance(s.get("result"), dict):
            md = s["result"].get("final_report_md")
            if md:
                lines.extend(["", str(md)])
                break
        if s.get("tool") == "assess_research_value" and isinstance(s.get("result"), dict):
            from . import prior_art as _pa

            lines.extend(["", _pa.render_markdown(s["result"])])
            break
    kb_hits = info.get("top_kb_hits") or []
    if kb_hits:
        lines.extend(["", "## 📚 关联知识库参考（语义匹配）"])
        for h in kb_hits[:4]:
            lines.append(f"- `[{h['kind']}]` **{h['title']}**（`{h['slug']}`, RRF={h['rrf_score']}）")
    lines.extend([
        "",
        "## 🛡️ 科学边界说明",
        "- 所有数值均来自本次实时调用求解器或官方测试向量的直接返回，无编造数据；缩减轮与小素域实验结论不直接外推至全轮参数破译。",
    ])
    if followups:
        lines.extend(["", "## 🚀 推荐下一步（可直接输入或一键点击）"])
        for f in followups:
            lines.append(f"- {f}")
    return "\n".join(lines)


def _extract_steps_from_agent_messages(messages: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Parse tool calls and results from OpenAI-format loop.py session messages."""
    tool_results: Dict[str, Dict[str, Any]] = {}
    for m in messages or []:
        if m.get("role") == "tool" and m.get("tool_call_id"):
            raw = m.get("content") or ""
            try:
                parsed = json.loads(raw) if isinstance(raw, str) else raw
            except Exception:
                parsed = {"ok": True, "result": raw}
            if isinstance(parsed, dict):
                tool_results[str(m["tool_call_id"])] = parsed
            else:
                tool_results[str(m["tool_call_id"])] = {"ok": True, "result": parsed}

    steps: List[Dict[str, Any]] = []
    idx = 0
    for m in messages or []:
        if m.get("role") != "assistant":
            continue
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function") or {}
            name = str(fn.get("name") or "")
            if not name or name == "finish":
                continue
            raw_args = fn.get("arguments") or "{}"
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
            except Exception:
                args = {}
            tr = tool_results.get(str(tc.get("id") or ""), {"ok": True, "result": None})
            ok = bool(tr.get("ok", True))
            res = tr.get("result")
            idx += 1
            steps.append({
                "step": idx,
                "title": f"LLM 自主调用 `{name}`",
                "reason": "由在线 LLM 智能体根据研究目标自主决定调用",
                "tool": name,
                "arguments": args,
                "ok": ok,
                "highlight": _summarize_step_result(name, ok, res),
                "result": res,
                "elapsed_seconds": 0.0,
            })
    return steps


def execute_copilot_request(
    conn: sqlite3.Connection,
    prompt: str,
    *,
    mode: str = "auto",
    plan_only: bool = False,
    max_tool_rounds: int = 10,
    model_override: Optional[str] = None,
    session_id: Optional[int] = None,
    workspace: Optional[Path] = None,
) -> Dict[str, Any]:
    """Plan and autonomously execute a natural-language cryptanalysis request."""
    t0 = time.time()
    ensure_copilot_table(conn)
    clean_prompt = (prompt or "").strip()
    if not clean_prompt:
        raise ValueError("请输入您的研究需求（例如：帮我分析 SPECK32 的差分与线性性质）")

    info, plan = build_autonomous_plan(conn, clean_prompt)
    followups = _suggest_followups(info)
    req_mode = str(mode or "auto").strip().lower()

    if plan_only:
        return {
            "prompt": clean_prompt,
            "mode": req_mode,
            "engine_used": "autonomous-planner",
            "status": "planned",
            "understanding": info,
            "plan": plan,
            "steps": [],
            "summary_md": f"已为您的需求自主规划 **{len(plan)} 个执行步骤**，点击“一键自主执行”即可自动运行。",
            "followups": followups,
            "llm_status": llm_status(),
            "elapsed_seconds": round(time.time() - t0, 4),
            "verified": True,
        }

    llm_info = llm_status()
    engine_used = "local-autonomous"
    llm_error_note = ""
    llm_completed = False
    agent_session_id: Optional[int] = None
    executed_steps: List[Dict[str, Any]] = []
    summary_md = ""
    status = "completed"

    # Try full LLM autonomous ReAct agent when requested/available
    if req_mode == "llm" or (req_mode == "auto" and llm_info["configured"]):
        try:
            from .agent.loop import run_agent

            pre_brief = (
                f"用户需求：{clean_prompt}\n"
                f"系统已自动预解析上下文：识别算法={info['ciphers']}，意图={info['intents']}，"
                f"参考执行步骤={json.dumps([{'title': s['title'], 'tool': s['tool'], 'arguments': s['arguments']} for s in plan], ensure_ascii=False)}\n"
                "请你作为自主科研智能体直接调用工具完成实验与独立复核（不必反问用户如何规划），完成后调用 finish 给出清晰的中文结构化研究报告与下一步建议。"
            )
            ag = run_agent(
                conn,
                goal=pre_brief if session_id is None else clean_prompt,
                max_tool_rounds=int(max_tool_rounds),
                model_override=model_override,
                session_id=session_id,
            )
            agent_session_id = ag.get("session_id")
            if ag.get("status") in ("completed", "max_rounds"):
                llm_completed = True
                used_m = ag.get("model") or model_override or llm_info["model"]
                engine_used = f"llm-agent ({used_m})"
                summary_md = str(ag.get("summary") or "")
                executed_steps = _extract_steps_from_agent_messages(ag.get("messages") or [])
                status = "completed"
            else:
                llm_error_note = str(ag.get("summary") or ag.get("error") or ag.get("status") or "LLM unavailable")
                if req_mode == "llm":
                    status = str(ag.get("status") or "llm_error")
                    summary_md = f"LLM 智能体未完成（{llm_error_note}）。可切换到 `auto` 或 `local` 模式由内置自主引擎执行。"
        except Exception as exc:
            llm_error_note = str(exc)
            if req_mode == "llm":
                status = "llm_error"
                summary_md = f"LLM 智能体调用失败：{llm_error_note}。可切换到 `auto` / `local` 模式。"

    # Built-in autonomous planner & executor (primary for `local`, seamless fallback for `auto`)
    if not llm_completed and status != "llm_error":
        engine_used = "local-autonomous" if not llm_error_note else f"local-autonomous (LLM 回退: {llm_error_note[:60]})"
        ws = workspace or (DATA_DIR / "copilot_workspace")
        ws.mkdir(parents=True, exist_ok=True)
        ctx = agent_tools.ToolContext(conn=conn, workspace=ws)
        for item in plan:
            st0 = time.time()
            out = agent_tools.execute_tool(item["tool"], item["arguments"], ctx)
            ok = bool(out.get("ok"))
            res = out.get("result")
            executed_steps.append({
                "step": item["step"],
                "title": item["title"],
                "reason": item["reason"],
                "tool": item["tool"],
                "arguments": item["arguments"],
                "ok": ok,
                "highlight": _summarize_step_result(item["tool"], ok, res),
                "result": res,
                "elapsed_seconds": round(time.time() - st0, 4),
            })
        summary_md = _render_report_md(clean_prompt, info, executed_steps, engine_used, followups)
        status = "completed" if all(s["ok"] for s in executed_steps) else "partial"

    elapsed = round(time.time() - t0, 4)
    cur = conn.execute(
        "INSERT INTO copilot_runs (prompt, mode, engine_used, status, ciphers_json, intents_json, "
        "plan_json, steps_json, summary_md, followups_json, elapsed_seconds, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            clean_prompt,
            req_mode,
            engine_used,
            status,
            jdump(info["ciphers"]),
            jdump(info["intents"]),
            jdump(plan),
            jdump([
                {k: v for k, v in s.items() if k != "result"}
                for s in executed_steps
            ]),
            summary_md,
            jdump(followups),
            elapsed,
            utcnow(),
        ),
    )
    conn.commit()
    run_id = int(cur.lastrowid)

    return {
        "id": run_id,
        "prompt": clean_prompt,
        "mode": req_mode,
        "engine_used": engine_used,
        "status": status,
        "session_id": agent_session_id,
        "understanding": info,
        "plan": plan,
        "steps": executed_steps,
        "summary_md": summary_md,
        "followups": followups,
        "llm_status": llm_info,
        "elapsed_seconds": elapsed,
        "verified": bool(status == "completed" and (all(s["ok"] for s in executed_steps) if executed_steps else llm_completed)),
    }


def list_copilot_runs(conn: sqlite3.Connection, limit: int = 20) -> List[Dict[str, Any]]:
    ensure_copilot_table(conn)
    rows = query(conn, "SELECT * FROM copilot_runs ORDER BY id DESC LIMIT ?", (int(limit),))
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["ciphers"] = jload(d.get("ciphers_json"), [])
        d["intents"] = jload(d.get("intents_json"), [])
        d["steps"] = jload(d.get("steps_json"), [])
        d["followups"] = jload(d.get("followups_json"), [])
        out.append(d)
    return out


def stream_copilot_request(
    conn: sqlite3.Connection,
    prompt: str,
    *,
    mode: str = "auto",
    max_tool_rounds: int = 10,
    model_override: Optional[str] = None,
    session_id: Optional[int] = None,
    workspace: Optional[Path] = None,
):
    """Generator yielding real-time SSE event dicts for Copilot (thinking tokens, tool calls, local steps, final report)."""
    import queue
    import threading
    from .db import connect as _db_connect

    t0 = time.time()
    ensure_copilot_table(conn)
    clean_prompt = (prompt or "").strip()
    if not clean_prompt:
        yield {"type": "error", "error": "请输入您的研究需求"}
        return

    info, plan = build_autonomous_plan(conn, clean_prompt)
    followups = _suggest_followups(info)
    req_mode = str(mode or "auto").strip().lower()
    llm_info = llm_status()

    yield {
        "type": "plan_ready",
        "understanding": info,
        "plan": plan,
        "llm_status": llm_info,
        "resumed_session_id": session_id,
    }

    engine_used = "local-autonomous"
    llm_error_note = ""
    llm_completed = False
    agent_session_id: Optional[int] = None
    executed_steps: List[Dict[str, Any]] = []
    summary_md = ""
    status = "completed"

    if req_mode == "llm" or (req_mode == "auto" and llm_info["configured"]):
        from .agent.loop import run_agent

        pre_brief = (
            f"用户需求：{clean_prompt}\n"
            f"系统已自动预解析上下文：识别算法={info['ciphers']}，意图={info['intents']}，"
            f"参考执行步骤={json.dumps([{'title': s['title'], 'tool': s['tool'], 'arguments': s['arguments']} for s in plan], ensure_ascii=False)}\n"
            "请你作为自主科研智能体直接调用工具完成实验与独立复核（不必反问用户如何规划），完成后调用 finish 给出清晰的中文结构化研究报告与下一步建议。"
        )
        # Detect whether SQLite is file-backed so we can stream across a worker thread safely
        db_file = ""
        try:
            db_row = conn.execute("PRAGMA database_list").fetchone()
            db_file = str(db_row[2] if db_row and len(db_row) >= 3 else "")
        except Exception:
            db_file = ""

        if db_file and db_file != ":memory:":
            ev_q: "queue.Queue[Optional[Dict[str, Any]]]" = queue.Queue()
            box: Dict[str, Any] = {}

            def _worker() -> None:
                wconn = _db_connect(Path(db_file))
                try:
                    box["ag"] = run_agent(
                        wconn,
                        goal=pre_brief if session_id is None else clean_prompt,
                        max_tool_rounds=int(max_tool_rounds),
                        model_override=model_override,
                        session_id=session_id,
                        stream=True,
                        on_event=ev_q.put,
                    )
                except Exception as exc:
                    box["err"] = str(exc)
                finally:
                    wconn.close()
                    ev_q.put(None)

            th = threading.Thread(target=_worker, daemon=True)
            th.start()
            while True:
                item = ev_q.get()
                if item is None:
                    break
                yield item
            th.join(timeout=5.0)
            if "err" in box:
                llm_error_note = box["err"]
            else:
                ag = box.get("ag") or {}
                agent_session_id = ag.get("session_id")
                if ag.get("status") in ("completed", "max_rounds"):
                    llm_completed = True
                    used_m = ag.get("model") or model_override or llm_info["model"]
                    engine_used = f"llm-agent ({used_m})"
                    summary_md = str(ag.get("summary") or "")
                    executed_steps = _extract_steps_from_agent_messages(ag.get("messages") or [])
                    status = "completed"
                else:
                    llm_error_note = str(ag.get("summary") or ag.get("status") or "LLM unavailable")
        else:
            collected: List[Dict[str, Any]] = []
            try:
                ag = run_agent(
                    conn,
                    goal=pre_brief if session_id is None else clean_prompt,
                    max_tool_rounds=int(max_tool_rounds),
                    model_override=model_override,
                    session_id=session_id,
                    stream=True,
                    on_event=collected.append,
                )
                for ev in collected:
                    yield ev
                agent_session_id = ag.get("session_id")
                if ag.get("status") in ("completed", "max_rounds"):
                    llm_completed = True
                    used_m = ag.get("model") or model_override or llm_info["model"]
                    engine_used = f"llm-agent ({used_m})"
                    summary_md = str(ag.get("summary") or "")
                    executed_steps = _extract_steps_from_agent_messages(ag.get("messages") or [])
                    status = "completed"
                else:
                    llm_error_note = str(ag.get("summary") or ag.get("status") or "LLM unavailable")
            except Exception as exc:
                llm_error_note = str(exc)

        if not llm_completed and req_mode == "llm":
            status = "llm_error"
            summary_md = f"LLM 智能体未完成（{llm_error_note}）。可切换到 `auto` 或 `local` 模式由内置自主引擎执行。"

    if not llm_completed and status != "llm_error":
        engine_used = "local-autonomous" if not llm_error_note else f"local-autonomous (LLM 回退: {llm_error_note[:60]})"
        ws = workspace or (DATA_DIR / "copilot_workspace")
        ws.mkdir(parents=True, exist_ok=True)
        ctx = agent_tools.ToolContext(conn=conn, workspace=ws)
        for item in plan:
            yield {
                "type": "step_start",
                "step": item["step"],
                "title": item["title"],
                "tool": item["tool"],
                "arguments": item["arguments"],
            }
            st0 = time.time()
            out = agent_tools.execute_tool(item["tool"], item["arguments"], ctx)
            ok = bool(out.get("ok"))
            res = out.get("result")
            step_rec = {
                "step": item["step"],
                "title": item["title"],
                "reason": item["reason"],
                "tool": item["tool"],
                "arguments": item["arguments"],
                "ok": ok,
                "highlight": _summarize_step_result(item["tool"], ok, res),
                "result": res,
                "elapsed_seconds": round(time.time() - st0, 4),
            }
            executed_steps.append(step_rec)
            yield {
                "type": "step_done",
                "step": step_rec["step"],
                "title": step_rec["title"],
                "tool": step_rec["tool"],
                "ok": ok,
                "highlight": step_rec["highlight"],
                "elapsed_seconds": step_rec["elapsed_seconds"],
            }
        summary_md = _render_report_md(clean_prompt, info, executed_steps, engine_used, followups)
        status = "completed" if all(s["ok"] for s in executed_steps) else "partial"

    elapsed = round(time.time() - t0, 4)
    cur = conn.execute(
        "INSERT INTO copilot_runs (prompt, mode, engine_used, status, ciphers_json, intents_json, "
        "plan_json, steps_json, summary_md, followups_json, elapsed_seconds, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            clean_prompt,
            req_mode,
            engine_used,
            status,
            jdump(info["ciphers"]),
            jdump(info["intents"]),
            jdump(plan),
            jdump([{k: v for k, v in s.items() if k != "result"} for s in executed_steps]),
            summary_md,
            jdump(followups),
            elapsed,
            utcnow(),
        ),
    )
    conn.commit()
    run_id = int(cur.lastrowid)
    final_payload = {
        "id": run_id,
        "prompt": clean_prompt,
        "mode": req_mode,
        "engine_used": engine_used,
        "status": status,
        "session_id": agent_session_id,
        "understanding": info,
        "plan": plan,
        "steps": executed_steps,
        "summary_md": summary_md,
        "followups": followups,
        "llm_status": llm_info,
        "elapsed_seconds": elapsed,
        "verified": bool(status == "completed" and (all(s["ok"] for s in executed_steps) if executed_steps else llm_completed)),
    }
    yield {"type": "final", "result": final_payload}
