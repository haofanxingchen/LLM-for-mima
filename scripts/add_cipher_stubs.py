"""Create concise cipher records for algorithms whose attack data is curated.

These stubs carry parameters and structure only.  They are deliberately marked
verified: false until a reference implementation and official test vectors are
added to the platform.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "kb" / "ciphers"

CIPHERS: Dict[str, Dict[str, Any]] = {
    "des": {
        "name": "DES",
        "family": "block",
        "structure": "Feistel",
        "block_bits": 64,
        "key_bits": 56,
        "rounds": 16,
        "year": 1977,
        "standard": "FIPS 46-3 (withdrawn)",
        "description": "经典 16 轮 Feistel 分组密码，56 比特有效密钥。差分与线性分析的历史基准，已不具备现代安全性。",
        "notes": "8 个 S 盒、32 比特轮函数、16 轮子密钥。",
    },
    "lea": {
        "name": "LEA",
        "family": "block",
        "structure": "ARX",
        "block_bits": 128,
        "key_bits": 128,
        "rounds": 24,
        "year": 2013,
        "standard": "ISO/IEC 29192-2",
        "description": "韩国轻量级 ARX 分组密码，128 比特分组，支持 128/192/256 比特密钥（24/28/32 轮）。轮函数由模加、循环移位和异或组成。",
        "notes": "轮函数使用 32 比特字；密钥编排与轮常数需按标准补全。",
    },
    "hight": {
        "name": "HIGHT",
        "family": "block",
        "structure": "Generalized Feistel (ARX)",
        "block_bits": 64,
        "key_bits": 128,
        "rounds": 32,
        "year": 2006,
        "standard": "ISO/IEC 18033-3",
        "description": "韩国轻量级分组密码，64 比特分组、128 比特密钥、32 轮广义 Feistel，仅使用模 2^8 加法、异或和循环移位。",
        "notes": "轮函数包含 8 比特 ARX 结构；白化密钥与子密钥需按标准补全。",
    },
    "cham": {
        "name": "CHAM",
        "family": "block",
        "structure": "4-branch Generalized Feistel (ARX)",
        "block_bits": 64,
        "key_bits": 128,
        "rounds": 88,
        "year": 2017,
        "standard": "ICISC 2019 revision",
        "description": "韩国轻量级 ARX 分组密码，64/128 比特参数版本。因相关密钥差分分析将轮数从 80 修订为 88。",
        "notes": "CHAM-64/128 原 80 轮，2019 年修订为 88 轮。",
    },
    "twine": {
        "name": "TWINE",
        "family": "block",
        "structure": "16-branch Generalized Feistel",
        "block_bits": 64,
        "key_bits": 80,
        "rounds": 36,
        "year": 2012,
        "standard": "SAC 2012",
        "description": "轻量级广义 Feistel 分组密码，64 比特分组，支持 80/128 比特密钥，36/36 轮，使用 4 比特 S 盒。",
        "notes": "16 分支 Type-2 GFN；轮常数与密钥编排需按论文补全。",
    },
    "clefia": {
        "name": "CLEFIA",
        "family": "block",
        "structure": "4-branch Generalized Feistel (DSM)",
        "block_bits": 128,
        "key_bits": 128,
        "rounds": 18,
        "year": 2007,
        "standard": "ISO/IEC 29192-2",
        "description": "Sony 提出的 128 比特分组密码，支持 128/192/256 比特密钥（18/22/26 轮），采用 4 分支广义 Feistel 与扩散切换机制。",
        "notes": "包含 8 比特 S 盒与 32 比特字线性层。",
    },
    "camellia": {
        "name": "Camellia",
        "family": "block",
        "structure": "Feistel with FL/FL^-1",
        "block_bits": 128,
        "key_bits": 128,
        "rounds": 18,
        "year": 2000,
        "standard": "ISO/IEC 18033-3 / RFC 3713",
        "description": "日本 NTT/Mitsubishi 设计的 128 比特分组密码，支持 128/192/256 比特密钥（18/24/24 轮），含 FL/FL^-1 层。",
        "notes": "轮函数使用 8 比特 S 盒与 64 比特字操作。",
    },
    "lblock": {
        "name": "LBlock",
        "family": "block",
        "structure": "32-round Generalized Feistel",
        "block_bits": 64,
        "key_bits": 80,
        "rounds": 32,
        "year": 2011,
        "standard": "ACNS 2011",
        "description": "轻量级 64 比特分组密码，80 比特密钥，32 轮 32 分支广义 Feistel，使用 4 比特 S 盒。",
        "notes": "轮函数包含 8 个 4 比特 S 盒与半字节置换。",
    },
    "piccolo": {
        "name": "Piccolo",
        "family": "block",
        "structure": "4-branch Generalized Feistel",
        "block_bits": 64,
        "key_bits": 80,
        "rounds": 25,
        "year": 2011,
        "standard": "CHES 2011",
        "description": "超轻量级 64 比特分组密码，支持 80/128 比特密钥（25/31 轮），4 分支广义 Feistel，轮函数仅 4 比特 S 盒与简单线性层。",
        "notes": "包含轮密钥白化与可选的解密结构。",
    },
    "warp": {
        "name": "WARP",
        "family": "block",
        "structure": "32-branch Generalized Feistel",
        "block_bits": 128,
        "key_bits": 128,
        "rounds": 41,
        "year": 2020,
        "standard": "SAC 2020",
        "description": "面向硬件实现的 128 比特分组密码，41 轮 32 分支广义 Feistel，4 比特 S 盒，强调低延迟与低面积。",
        "notes": "轮函数使用 4 比特 S 盒与半字节置换。",
    },
    "craft": {
        "name": "CRAFT",
        "family": "block",
        "structure": "SPN (tweakable)",
        "block_bits": 64,
        "key_bits": 128,
        "rounds": 32,
        "year": 2019,
        "standard": "ToSC 2019",
        "description": "64 比特可调分组密码，128 比特密钥 + 64 比特 tweak，32 轮 SPN，设计目标是抗差分故障攻击。",
        "notes": "64 比特 tweak 与轮密钥交替注入；S 盒为对合结构。",
    },
    "grain-128": {
        "name": "Grain-128",
        "family": "stream",
        "structure": "LFSR/NFSR",
        "block_bits": 0,
        "key_bits": 128,
        "rounds": 256,
        "year": 2006,
        "standard": "eSTREAM",
        "description": "Grain 系列的 128 比特密钥流密码，128 比特 LFSR + 128 比特 NFSR，256 拍初始化。Grain-128AEAD 的前身。",
        "notes": "rounds 记录初始化拍数。",
    },
    "chacha20": {
        "name": "ChaCha20",
        "family": "stream",
        "structure": "ARX",
        "block_bits": 0,
        "key_bits": 256,
        "rounds": 20,
        "year": 2008,
        "standard": "RFC 7539 / RFC 8439",
        "description": "基于 ARX 的流密码，256 比特密钥、96 比特 nonce、32 比特计数器，20 轮（10 次双轮）。TLS/SSH 等广泛部署。",
        "notes": "轮函数为 4 个 quarter-round；20 轮为完整版本。",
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
                {
                    "name": info["name"],
                    "block_bits": info["block_bits"],
                    "key_bits": info["key_bits"],
                    "rounds": info["rounds"],
                }
            ],
            "components": [],
            "test_vectors": [],
        }
        path = OUT / f"{slug}.yaml"
        path.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
        print("wrote", path)


if __name__ == "__main__":
    main()
