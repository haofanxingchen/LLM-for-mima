"""Structural checks for cipher components (S-boxes, permutations, constants).

This is deliberately a *verification* capability, not a new cryptanalytic
search.  It reads the YAML-backed component rows, checks basic invariants, and
reports DDT/LAT summaries for S-boxes.  It gives every cipher in the KB at
least one executable check without pretending that a full differential search
has been implemented.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional

from .db import jload, query


def _sbox_props(table: List[int], bits: int) -> Dict[str, Any]:
    from .analysis.spn import build_bct, build_dlct, sbox_algebraic_degree

    n = 1 << bits
    max_diff = 0
    for a in range(1, n):
        counts = Counter(table[x] ^ table[x ^ a] for x in range(n))
        max_diff = max(max_diff, max(counts.values()))
    deg = sbox_algebraic_degree(table)
    props: Dict[str, Any] = {
        "differential_uniformity": max_diff,
        "algebraic_degree": deg["max_degree"],
        "fixed_points": sum(1 for x, y in enumerate(table) if x == y),
        "is_involution": all(table[table[x]] == x for x in range(n)),
    }
    if bits <= 5:
        parity = [bin(i).count("1") & 1 for i in range(n)]
        max_bias = 0.0
        for a in range(1, n):
            for b in range(1, n):
                total = 0
                for x in range(n):
                    total += 1 if (parity[x & a] ^ parity[table[x] & b]) == 0 else -1
                max_bias = max(max_bias, abs(total) / n)
        props["max_linear_bias"] = round(max_bias, 6)
        props["nonlinearity"] = round((1.0 - max_bias) * n / 2.0, 3)
        bct = build_bct(table)
        props["boomerang_uniformity"] = max(bct[a][b] for a in range(1, n) for b in range(1, n))
        dlct = build_dlct(table)
        props["dlct_max_abs"] = max(abs(dlct[a][b]) for a in range(1, n) for b in range(1, n))
    return props


def _check_sbox(name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    bits = int(spec.get("bits") or 4)
    tables = spec.get("tables")
    if tables is None and "table" in spec:
        tables = [spec["table"]]
    if not isinstance(tables, list) or not tables:
        return {"name": name, "kind": "sbox", "status": "metadata-only",
                "message": "no table in spec"}
    results = []
    for index, table in enumerate(tables):
        if not isinstance(table, list):
            results.append({"index": index, "status": "fail", "message": "table is not a list"})
            continue
        n = 1 << bits
        if len(table) != n:
            results.append({"index": index, "status": "fail",
                            "message": f"length {len(table)} != {n}"})
            continue
        if any(not isinstance(v, int) or v < 0 or v >= n for v in table):
            results.append({"index": index, "status": "fail",
                            "message": "entry outside range"})
            continue
        if len(set(table)) != n:
            results.append({"index": index, "status": "fail",
                            "message": "not a permutation"})
            continue
        results.append({"index": index, "status": "ok", **_sbox_props(table, bits)})
    ok = all(item["status"] == "ok" for item in results)
    return {"name": name, "kind": "sbox", "status": "ok" if ok else "fail",
            "tables": results}


def _check_permutation(name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    table = spec.get("table")
    if not isinstance(table, list) or not table:
        return {"name": name, "kind": "permutation", "status": "metadata-only",
                "message": "no permutation table in spec"}
    n = len(table)
    if sorted(table) != list(range(n)):
        return {"name": name, "kind": "permutation", "status": "fail",
                "message": f"not a permutation of 0..{n-1}"}
    return {"name": name, "kind": "permutation", "status": "ok",
            "bits": n, "order": n}


def _check_component(row: Dict[str, Any]) -> Dict[str, Any]:
    spec = jload(row.get("spec_json"), {}) or {}
    kind = str(row.get("kind") or "component")
    name = str(row.get("name") or "unnamed")
    if kind == "sbox":
        return _check_sbox(name, spec)
    if kind == "permutation":
        return _check_permutation(name, spec)
    if kind == "constant":
        ok = bool(spec)
        return {"name": name, "kind": kind, "status": "ok" if ok else "metadata-only",
                "keys": sorted(spec)[:12]}
    return {"name": name, "kind": kind, "status": "ok" if spec else "metadata-only",
            "keys": sorted(spec)[:12]}


def check_cipher(conn: sqlite3.Connection, cipher_slug: str) -> Dict[str, Any]:
    rows = query(
        conn,
        "SELECT * FROM components WHERE cipher_slug=? ORDER BY kind,name",
        (cipher_slug,),
    )
    results = [_check_component(dict(row)) for row in rows]
    ok = bool(results) and all(item["status"] in ("ok", "metadata-only") for item in results)
    return {
        "cipher": cipher_slug,
        "ok": ok,
        "components": len(results),
        "results": results,
    }


def check_all(conn: sqlite3.Connection) -> Dict[str, Any]:
    ciphers = [str(row["slug"]) for row in query(conn, "SELECT slug FROM ciphers ORDER BY slug")]
    items = [check_cipher(conn, slug) for slug in ciphers]
    return {
        "ok": all(item["ok"] for item in items),
        "ciphers": len(items),
        "components": sum(item["components"] for item in items),
        "items": items,
    }


def to_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# 组件结构检查报告",
        "",
        "> 这是结构/表属性检查，不是新的密码分析结果。",
        "",
        f"- 算法数：{report['ciphers']}",
        f"- 组件数：{report['components']}",
        f"- 总体：{'ok' if report['ok'] else '有失败项'}",
        "",
        "| 算法 | 组件 | 状态 | 说明 |",
        "| --- | ---: | --- | --- |",
    ]
    for item in report["items"]:
        notes = []
        for result in item["results"]:
            if result["status"] != "ok":
                notes.append(f"{result['name']}: {result['status']}")
        lines.append(
            f"| {item['cipher']} | {item['components']} | "
            f"{'ok' if item['ok'] else 'fail'} | {', '.join(notes) or '-'} |"
        )
    lines.append("")
    return "\n".join(lines)
