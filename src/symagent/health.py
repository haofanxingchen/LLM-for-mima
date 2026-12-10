"""Validation and test-vector coverage reports.

The platform has two different quality questions:

* ``validate`` asks whether the structured KB is internally consistent;
* test-vector coverage asks whether each cipher has a reference implementation
  and verified known-answer vectors.

Keeping them separate avoids treating an unimplemented cipher as a data error.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Optional

from . import kb
from .ciphers import supported
from .db import query

AREA_ORDER = ["attacks", "ciphers", "papers", "standards", "experiments", "plans", "evidence"]


def validation_summary(conn: sqlite3.Connection) -> Dict[str, Any]:
    warnings = kb.validate(conn)
    errors = [w for w in warnings if w["level"] == "error"]
    warns = [w for w in warnings if w["level"] == "warn"]
    grouped: Dict[str, Dict[str, Any]] = {}
    for item in warnings:
        area = item["area"]
        group = grouped.setdefault(area, {"area": area, "errors": 0, "warnings": 0, "items": []})
        if item["level"] == "error":
            group["errors"] += 1
        else:
            group["warnings"] += 1
        group["items"].append(item)
    groups = sorted(
        grouped.values(),
        key=lambda g: (-g["errors"], -g["warnings"], AREA_ORDER.index(g["area"])
                       if g["area"] in AREA_ORDER else 99),
    )
    return {
        "ok": not errors,
        "errors": len(errors),
        "warnings": len(warns),
        "items": warnings,
        "groups": groups,
        "areas": [g["area"] for g in groups],
    }


def vector_coverage(conn: sqlite3.Connection) -> Dict[str, Any]:
    implemented = set(supported())
    rows = query(
        conn,
        "SELECT c.slug,c.name,c.family,c.verified AS cipher_verified,"
        "COUNT(tv.id) AS vectors,COALESCE(SUM(tv.verified),0) AS verified "
        "FROM ciphers c LEFT JOIN test_vectors tv ON tv.cipher_slug=c.slug "
        "GROUP BY c.slug ORDER BY c.slug",
    )
    ciphers: List[Dict[str, Any]] = []
    counts = {
        "ciphers": 0,
        "implemented": 0,
        "verified": 0,
        "partial": 0,
        "missing_vectors": 0,
        "unimplemented": 0,
        "vectors": 0,
        "verified_vectors": 0,
    }
    for row in rows:
        item = dict(row)
        item["implemented"] = item["slug"] in implemented
        item["vectors"] = int(item["vectors"] or 0)
        item["verified"] = int(item["verified"] or 0)
        if item["vectors"] and item["verified"] == item["vectors"]:
            item["status"] = "verified"
        elif item["vectors"]:
            item["status"] = "partial"
        elif item["implemented"]:
            item["status"] = "missing_vectors"
        else:
            item["status"] = "unimplemented"
        counts["ciphers"] += 1
        counts["vectors"] += item["vectors"]
        counts["verified_vectors"] += item["verified"]
        counts[item["status"]] = counts.get(item["status"], 0) + 1
        if item["implemented"]:
            counts["implemented"] += 1
        ciphers.append(item)
    return {
        "counts": counts,
        "ciphers": ciphers,
        "missing_vectors": [c for c in ciphers if c["status"] == "missing_vectors"],
        "unimplemented": [c for c in ciphers if c["status"] == "unimplemented"],
        "partial": [c for c in ciphers if c["status"] == "partial"],
    }


def report(conn: sqlite3.Connection) -> Dict[str, Any]:
    validation = validation_summary(conn)
    vectors = vector_coverage(conn)
    return {
        "ok": validation["ok"] and not vectors["partial"]
              and not vectors["missing_vectors"],
        "validation": validation,
        "vectors": vectors,
    }


def to_markdown(data: Dict[str, Any], audit: Optional[Dict[str, Any]] = None) -> str:
    validation = data["validation"]
    vectors = data["vectors"]
    counts = vectors["counts"]
    lines = [
        "# SymAgent 验证与覆盖报告",
        "",
        "> 由 `symagent doctor --out docs/validation.md` 生成。",
        "",
        "## 摘要",
        "",
        "| 指标 | 数值 |",
        "| --- | ---: |",
        f"| validate errors | {validation['errors']} |",
        f"| validate warnings | {validation['warnings']} |",
        f"| ciphers | {counts['ciphers']} |",
        f"| implemented | {counts['implemented']} |",
        f"| vector verified ciphers | {counts['verified']} |",
        f"| test vectors | {counts['vectors']} |",
        f"| verified vectors | {counts['verified_vectors']} |",
        f"| unimplemented ciphers | {counts['unimplemented']} |",
    ]
    if audit:
        lines += [
            f"| DB integrity | {audit['db']['integrity']} |",
            f"| FTS docs | {audit['fts']['actual']}/{audit['fts']['expected']} |",
            f"| duplicate paper titles | {audit['duplicates']['papers']['title_groups_count']} |",
        ]
    lines += ["", "## validate 分组", ""]
    if not validation["groups"]:
        lines.append("没有 validate warning。")
    else:
        lines += ["| 区域 | errors | warnings |", "| --- | ---: | ---: |"]
        for group in validation["groups"]:
            lines.append(f"| `{group['area']}` | {group['errors']} | {group['warnings']} |")
        for group in validation["groups"]:
            lines += ["", f"### {group['area']}", ""]
            for item in group["items"][:50]:
                lines.append(f"- [{item['level']}] {item['message']}")
    lines += ["", "## 测试向量覆盖", "", "| 算法 | 名称 | 实现 | 向量 | 已验证 | 状态 |", "| --- | --- | :---: | ---: | ---: | --- |"]
    for cipher in vectors["ciphers"]:
        lines.append(
            f"| `{cipher['slug']}` | {cipher['name']} | "
            f"{'Y' if cipher['implemented'] else 'N'} | {cipher['vectors']} | "
            f"{cipher['verified']} | {cipher['status']} |"
        )
    return "\n".join(lines) + "\n"
