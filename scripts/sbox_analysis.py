"""Compute inverse S-box, DDT/LAT and basic cryptographic properties.

Reads S-box components from kb/ciphers/*.yaml and writes:
  data/sbox_properties.json
  docs/sbox-report.md
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import yaml

ROOT = Path(__file__).resolve().parents[1]
CIPHERS = ROOT / "kb" / "ciphers"
OUT_JSON = ROOT / "data" / "sbox_properties.json"
OUT_MD = ROOT / "docs" / "sbox-report.md"


def parse_tables(spec: Dict[str, Any]) -> List[List[int]]:
    if "tables" in spec:
        return [[int(x) for x in table] for table in spec["tables"]]
    if "table" in spec:
        return [[int(x) for x in spec["table"]]]
    if "table_hex" in spec:
        h = spec["table_hex"].strip()
        return [[int(h[i : i + 2], 16) for i in range(0, len(h), 2)]]
    return []


def anf_degree(sbox: List[int], n: int) -> int:
    size = 1 << n
    deg = 0
    for bit in range(n):
        a = [(sbox[x] >> bit) & 1 for x in range(size)]
        for i in range(n):
            step = 1 << i
            for mask in range(size):
                if mask & step:
                    a[mask] ^= a[mask ^ step]
        for mask, v in enumerate(a):
            if v:
                deg = max(deg, mask.bit_count())
    return deg


def analyze(name: str, sbox: List[int], cipher: str = "") -> Dict[str, Any]:
    n = len(sbox).bit_length() - 1
    if len(sbox) != 1 << n:
        raise ValueError(f"{name}: table size {len(sbox)} is not 2^n")
    size = 1 << n
    inv = [0] * size
    for x, y in enumerate(sbox):
        inv[y] = x

    ddt = [[0] * size for _ in range(size)]
    for x in range(size):
        for din in range(size):
            ddt[din][sbox[x] ^ sbox[x ^ din]] += 1
    du = max(ddt[din][dout] for din in range(1, size) for dout in range(size))

    # Walsh / LAT: sum (-1)^{a.x xor b.S(x)}
    parity = [bin(i).count("1") & 1 for i in range(size)]
    lat = [[0] * size for _ in range(size)]
    max_abs = 0
    for a in range(size):
        for b in range(size):
            if a == 0 and b == 0:
                continue
            s = 0
            for x in range(size):
                if parity[a & x] ^ parity[b & sbox[x]]:
                    s -= 1
                else:
                    s += 1
            lat[a][b] = s
            max_abs = max(max_abs, abs(s))
    nonlinearity = (size // 2) - (max_abs // 2)

    return {
        "name": name,
        "cipher": cipher,
        "bits": n,
        "differential_uniformity": du,
        "max_lat_abs": max_abs,
        "max_linear_bias": max_abs / size,
        "nonlinearity": nonlinearity,
        "algebraic_degree": anf_degree(sbox, n),
        "sbox_hex": "".join(f"{x:02x}" if n == 8 else f"{x:x}" for x in sbox),
        "inverse_hex": "".join(f"{x:02x}" if n == 8 else f"{x:x}" for x in inv),
        "sbox": sbox,
        "inverse": inv,
    }


def main() -> None:
    results: List[Dict[str, Any]] = []
    seen = set()
    for path in sorted(CIPHERS.glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        cipher = doc.get("cipher", {})
        for comp in doc.get("components", []):
            if comp.get("kind") != "sbox":
                continue
            spec = comp.get("spec", {})
            tables = parse_tables(spec)
            if not tables:
                continue
            base_name = comp.get("name") or f"{cipher.get('slug')} S-box"
            slug = str(cipher.get("slug") or "")
            for index, table in enumerate(tables):
                name = base_name if len(tables) == 1 else f"{slug.upper()} S{index}"
                key = (name, tuple(table))
                if key in seen:
                    continue
                seen.add(key)
                try:
                    results.append(analyze(name, table, cipher=slug))
                except Exception as exc:
                    print(f"SKIP {name}: {exc}")

    OUT_JSON.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# S 盒属性与逆表（自动生成）",
        "",
        "> 由 `scripts/sbox_analysis.py` 从 `kb/ciphers/*.yaml` 的 S 盒组件计算。",
        "",
        "| 算法 | S 盒 | bits | 差分均匀度 | max\\|LAT\\| | 最大线性偏差 | 非线性度 | 代数次数 |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        lines.append(
            f"| {r.get('cipher', '-')} | {r['name']} | {r['bits']} | {r['differential_uniformity']} | {r['max_lat_abs']} | "
            f"{r['max_linear_bias']:.4f} | {r['nonlinearity']} | {r['algebraic_degree']} |"
        )
    lines += ["", "## 逆 S 盒", ""]
    for r in results:
        lines.append(f"### {r['name']}")
        lines.append("")
        lines.append(f"- S 盒：`{r['sbox_hex']}`")
        lines.append(f"- 逆 S 盒：`{r['inverse_hex']}`")
        lines.append("")
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"analyzed {len(results)} S-boxes -> {OUT_JSON} / {OUT_MD}")


if __name__ == "__main__":
    main()
