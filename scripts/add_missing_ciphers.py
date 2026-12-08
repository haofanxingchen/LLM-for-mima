"""Add algorithm stubs required by the teacher's task breakdown PDF.

Parameters are from public design specifications; entries are marked
verified: false until a reference implementation + official test vectors are
added.  S-box tables included here are the standard design S-boxes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "kb" / "ciphers"

CIPHERS: Dict[str, Dict[str, Any]] = {
    "led": {
        "name": "LED",
        "family": "block",
        "structure": "SPN",
        "block_bits": 64,
        "key_bits": 64,
        "rounds": 32,
        "year": 2011,
        "standard": "CHES 2011",
        "description": "轻量级 SPN 分组密码，64 比特分组，支持 64/128 比特密钥（32/48 轮），使用 PRESENT 类 4 比特 S 盒与 AES 类列混合。",
        "notes": "LED-64=32 轮，LED-128=48 轮；轮常数由 6 比特 LFSR 生成。",
        "variants": [("LED-64", 64, 64, 32), ("LED-128", 64, 128, 48)],
        "components": [{
            "kind": "sbox", "name": "LED S-box", "source": "CHES 2011",
            "spec": {"bits": 4, "table": [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2]},
            "properties": {"differential_uniformity": 4, "algebraic_degree": 3},
        }],
    },
    "midori": {
        "name": "MIDORI",
        "family": "block",
        "structure": "SPN",
        "block_bits": 64,
        "key_bits": 128,
        "rounds": 16,
        "year": 2015,
        "standard": "ASIACRYPT 2015",
        "description": "低能耗轻量级分组密码，MIDORI-64 为 64 比特分组、16 轮；MIDORI-128 为 128 比特分组、16 轮，使用 4 比特 S 盒与轻量线性层。",
        "notes": "MIDORI-64/128 与 MIDORI-128/128 的线性层不同；轮常数由 LFSR 生成。",
        "variants": [("MIDORI-64", 64, 128, 16), ("MIDORI-128", 128, 128, 16)],
        "components": [{
            "kind": "sbox", "name": "MIDORI S-box", "source": "ASIACRYPT 2015",
            "spec": {"bits": 4, "table": [12, 10, 13, 3, 14, 11, 15, 7, 8, 9, 1, 5, 0, 2, 4, 6]},
            "properties": {"differential_uniformity": 4},
        }],
    },
    "prince": {
        "name": "PRINCE",
        "family": "block",
        "structure": "SPN",
        "block_bits": 64,
        "key_bits": 128,
        "rounds": 12,
        "year": 2012,
        "standard": "ASIACRYPT 2012",
        "description": "低延迟分组密码，64 比特分组、128 比特密钥、12 轮；采用 FX 构造与对合结构，加解密共享大部分电路。",
        "notes": "PRINCE 的 128 比特密钥中 64 比特用于 FX 白化；有效安全强度约 64 比特。",
        "variants": [("PRINCE", 64, 128, 12)],
        "components": [{
            "kind": "sbox", "name": "PRINCE S-box", "source": "ASIACRYPT 2012",
            "spec": {"bits": 4, "table": [11, 15, 3, 2, 10, 12, 9, 1, 6, 7, 8, 0, 14, 5, 13, 4]},
            "properties": {"differential_uniformity": 4},
        }],
    },
    "rectangle": {
        "name": "RECTANGLE",
        "family": "block",
        "structure": "SPN (bit-slice)",
        "block_bits": 64,
        "key_bits": 80,
        "rounds": 25,
        "year": 2014,
        "standard": "design paper / bit-slice",
        "description": "面向位切片实现的轻量级 SPN 分组密码，64 比特分组，支持 80/128 比特密钥，25 轮，4 比特 S 盒与移位行线性层。",
        "notes": "RECTANGLE-80/128；适合 bitsliced 软件实现。",
        "variants": [("RECTANGLE-80", 64, 80, 25), ("RECTANGLE-128", 64, 128, 25)],
        "components": [{
            "kind": "sbox", "name": "RECTANGLE S-box", "source": "design paper",
            "spec": {"bits": 4, "table": [9, 4, 15, 10, 14, 1, 13, 2, 6, 12, 7, 3, 5, 11, 8, 0]},
            "properties": {"differential_uniformity": 4},
        }],
    },
    "tea": {
        "name": "TEA",
        "family": "block",
        "structure": "Feistel (ARX)",
        "block_bits": 64,
        "key_bits": 128,
        "rounds": 64,
        "year": 1994,
        "standard": "Wheeler & Needham, 1994",
        "description": "Tiny Encryption Algorithm：64 比特分组、128 比特密钥、64 轮 Feistel ARX，使用模 2^32 加法、移位与异或。",
        "notes": "TEA 存在等效密钥与相关密钥弱点；作为 ARX 教学基线。",
        "variants": [("TEA", 64, 128, 64)],
        "components": [],
    },
    "xtea": {
        "name": "XTEA",
        "family": "block",
        "structure": "Feistel (ARX)",
        "block_bits": 64,
        "key_bits": 128,
        "rounds": 64,
        "year": 1997,
        "standard": "Wheeler & Needham, 1997",
        "description": "TEA 的改进版：64 比特分组、128 比特密钥、64 轮 Feistel ARX，使用更复杂的密钥编排与轮常数。",
        "notes": "修复 TEA 的部分相关密钥弱点。",
        "variants": [("XTEA", 64, 128, 64)],
        "components": [],
    },
    "sparx": {
        "name": "SPARX",
        "family": "block",
        "structure": "ARX (Feistel/SPN hybrid)",
        "block_bits": 64,
        "key_bits": 128,
        "rounds": 24,
        "year": 2016,
        "standard": "ASIACRYPT 2016",
        "description": "基于 ARX 的轻量级分组密码族，SPARX-64/128 为 24 轮，SPARX-128/128 为 32 轮，SPARX-128/256 为 40 轮；核心是 64 比特 ARX-box。",
        "notes": "参数/轮数需按设计论文复核。",
        "variants": [("SPARX-64/128", 64, 128, 24), ("SPARX-128/128", 128, 128, 32), ("SPARX-128/256", 128, 256, 40)],
        "components": [],
    },
    "alzette": {
        "name": "Alzette",
        "family": "component",
        "structure": "ARX S-box",
        "block_bits": 64,
        "key_bits": 0,
        "rounds": 0,
        "year": 2020,
        "standard": "CRYPTO 2020",
        "description": "64 比特 ARX-box，设计用于 SPARKLE 等轻量级算法；作为 ARX 组件/零件库条目，不是独立分组密码。",
        "notes": "Alzette 是组件而非完整密码；参数与实现需按论文补。",
        "variants": [("Alzette", 64, 0, 0)],
        "components": [],
    },
    "salsa20": {
        "name": "Salsa20",
        "family": "stream",
        "structure": "ARX",
        "block_bits": 0,
        "key_bits": 256,
        "rounds": 20,
        "year": 2008,
        "standard": "eSTREAM Portfolio",
        "description": "基于 ARX 的流密码，支持 128/256 比特密钥、64 比特 nonce，20 轮（Salsa20/20），是 ChaCha20 的前身。",
        "notes": "Salsa20/20 为完整版本；Salsa20/12、Salsa20/8 为约减轮版本。",
        "variants": [("Salsa20/20", 0, 256, 20), ("Salsa20/12", 0, 256, 12), ("Salsa20/8", 0, 256, 8)],
        "components": [],
    },
    "sha512": {
        "name": "SHA-512",
        "family": "hash",
        "structure": "Merkle-Damgard",
        "block_bits": 1024,
        "key_bits": 0,
        "rounds": 80,
        "year": 2001,
        "standard": "FIPS 180-4",
        "description": "SHA-2 家族的 512 比特摘要版本，1024 比特消息块、80 步压缩函数，使用 64 比特字。",
        "notes": "SHA-512/224、SHA-512/256 是截断变体。",
        "variants": [("SHA-512", 1024, 0, 80), ("SHA-512/256", 1024, 0, 80), ("SHA-512/224", 1024, 0, 80)],
        "components": [],
    },
    "photon": {
        "name": "PHOTON",
        "family": "hash",
        "structure": "Sponge",
        "block_bits": 0,
        "key_bits": 0,
        "rounds": 12,
        "year": 2011,
        "standard": "CHES 2011",
        "description": "轻量级海绵 Hash 族，使用 4 比特 S 盒与 AES 类线性层；常见参数 PHOTON-256/32/32 输出 256 比特。",
        "notes": "不同 PHOTON 变体的 state/rate/capacity/round 不同；需按设计论文补全。",
        "variants": [("PHOTON-256/32/32", 0, 0, 12)],
        "components": [],
    },
    "gimli": {
        "name": "Gimli",
        "family": "permutation",
        "structure": "permutation",
        "block_bits": 0,
        "key_bits": 0,
        "rounds": 24,
        "year": 2017,
        "standard": "CHES 2017",
        "description": "384 比特跨平台置换，24 轮，使用 SP-box、小规模线性层与轮常数；可用于 Hash/AEAD 构造。",
        "notes": "Gimli 是置换而非独立密码；作为海绵/置换组件条目。",
        "variants": [("Gimli", 0, 0, 24)],
        "components": [],
    },
    "xoodoo": {
        "name": "Xoodoo",
        "family": "permutation",
        "structure": "permutation",
        "block_bits": 0,
        "key_bits": 0,
        "rounds": 12,
        "year": 2018,
        "standard": "Xoodoo Cookbook / Xoodyak",
        "description": "384 比特置换，12 轮，使用 3×4×32 状态与 χ/θ/ρ/ι 类步骤；是 Xoodyak 的核心置换。",
        "notes": "Xoodoo 是置换组件；Xoodyak 是 NIST LWC 决赛候选。",
        "variants": [("Xoodoo[12]", 0, 0, 12)],
        "components": [],
    },
}


def main() -> None:
    for slug, info in CIPHERS.items():
        doc = {
            "cipher": {
                "slug": slug,
                "name": info["name"],
                "family": info["family"],
                "structure": info["structure"],
                "block_bits": info["block_bits"],
                "key_bits": info["key_bits"],
                "rounds": info["rounds"],
                "year": info["year"],
                "standard": info["standard"],
                "verified": False,
                "description": info["description"],
                "spec": {"note": info["notes"]},
            },
            "variants": [
                {"name": n, "block_bits": b, "key_bits": k, "rounds": r}
                for n, b, k, r in info["variants"]
            ],
            "components": info["components"],
            "test_vectors": [],
        }
        path = OUT / f"{slug}.yaml"
        path.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
        print("wrote", path)


if __name__ == "__main__":
    main()
