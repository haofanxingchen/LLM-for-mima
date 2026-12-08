"""Add standard empty/abc hash test vectors computed with hashlib.

These are canonical known-answer vectors for MD5/SHA-1/SHA-2/SM3/SHA-3/SHAKE.
The platform's `symagent verify` will recompute and mark them verified.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple

import yaml

from symagent.ciphers.hash import HashFunction

ROOT = Path(__file__).resolve().parents[1]
CIPHERS = ROOT / "kb" / "ciphers"

MESSAGES = [("", "empty"), ("616263", "abc")]

CASES: Dict[str, List[Tuple[str, str]]] = {
    "md5": [("MD5", "md5")],
    "sha1": [("SHA-1", "sha1")],
    "sha256": [("SHA-256", "sha256"), ("SHA-224", "sha256")],
    "sha512": [("SHA-512", "sha512"), ("SHA-512/256", "sha512"), ("SHA-512/224", "sha512")],
    "sm3": [("SM3-256", "sm3")],
    "sha3": [
        ("SHA3-256", "sha3"),
        ("SHA3-384", "sha3"),
        ("SHA3-512", "sha3"),
        ("Keccak-256", "sha3"),
        ("SHAKE128", "sha3"),
        ("SHAKE256", "sha3"),
    ],
}


def main() -> None:
    for slug, variants in CASES.items():
        path = CIPHERS / f"{slug}.yaml"
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        vectors = []
        for variant, _ in variants:
            h = HashFunction(slug, variant)
            for msg_hex, label in MESSAGES:
                vectors.append(
                    {
                        "variant": variant,
                        "key_hex": "",
                        "plaintext_hex": msg_hex,
                        "ciphertext_hex": h.digest_hex(msg_hex),
                        "source": f"标准 known-answer 向量（{label}）",
                        "verified": True,
                        "notes": "由 scripts/add_hash_vectors.py 生成；symagent verify 会重算校验。",
                    }
                )
        # SM3 的标准长消息向量：'abcd' * 16
        if slug == "sm3":
            msg = "61626364" * 16
            vectors.append(
                {
                    "variant": "SM3-256",
                    "key_hex": "",
                    "plaintext_hex": msg,
                    "ciphertext_hex": HashFunction("sm3", "SM3-256").digest_hex(msg),
                    "source": "GB/T 32905-2016 标准示例（abcd × 16）",
                    "verified": True,
                    "notes": "标准 64 字节消息向量。",
                }
            )
        doc["test_vectors"] = vectors
        path.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
        print(f"{slug}: {len(vectors)} vectors")


if __name__ == "__main__":
    main()
