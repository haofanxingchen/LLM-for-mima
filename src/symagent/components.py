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


def _max_linear_bias(table: List[int], bits: int) -> float:
    """Exact maximum |correlation| via Walsh-Hadamard transform.

    For each nonzero output mask b, transform the sign vector
    (-1)^{b·S(x)}; the largest absolute transformed coefficient over nonzero
    input masks a is max_{a,b != 0} |sum_x (-1)^{a·x + b·S(x)}|.  Fast enough
    for 8-bit S-boxes (255 transforms of length 256).
    """
    n = 1 << bits
    parity = [bin(i).count("1") & 1 for i in range(n)]
    best = 0
    for b in range(1, n):
        arr = [1 if parity[table[x] & b] == 0 else -1 for x in range(n)]
        step = 1
        while step < n:
            jump = step * 2
            for start in range(0, n, jump):
                for j in range(start, start + step):
                    u = arr[j]
                    v = arr[j + step]
                    arr[j] = u + v
                    arr[j + step] = u - v
            step = jump
        # Index 0 is a=0 (zero input mask); standard linear bias excludes it.
        for value in arr[1:]:
            magnitude = value if value >= 0 else -value
            if magnitude > best:
                best = magnitude
    return best / float(n)


def _sbox_props(table: List[int], bits: int) -> Dict[str, Any]:
    n = 1 << bits
    max_diff = 0
    for a in range(1, n):
        counts = Counter(table[x] ^ table[x ^ a] for x in range(n))
        max_diff = max(max_diff, max(counts.values()))
    props: Dict[str, Any] = {"differential_uniformity": max_diff}
    if bits <= 8:
        max_bias = _max_linear_bias(table, bits)
        props["max_linear_bias"] = round(max_bias, 6)
        props["nonlinearity"] = round((1.0 - max_bias) * n / 2.0, 3)
    return props


def _check_sbox(name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    bits = int(spec.get("bits") or 4)
    n = 1 << bits
    tables = spec.get("tables")
    if tables is None and "table" in spec:
        tables = [spec["table"]]
    if tables is None and spec.get("table_hex"):
        try:
            raw = bytes.fromhex(str(spec["table_hex"]).strip())
            tables = [list(raw)] if len(raw) == n else None
        except ValueError:
            tables = None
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
