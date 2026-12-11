"""Knowledge-base field-completeness report.

`symagent validate` answers "is this record broken?"; this report answers
"which records are still thin?"  It is a maintenance view, not a claim of
completeness.
"""

from __future__ import annotations

import datetime as dt
import sqlite3
from typing import Any, Dict, List

from . import capabilities, kb
from .db import query, query_one
from .graph import PROBABILITY_ATTACK_TYPES


def build(conn: sqlite3.Connection) -> Dict[str, Any]:
    ciphers = [dict(r) for r in query(conn, "SELECT * FROM ciphers ORDER BY family,name")]
    vectors = {
        str(r["cipher_slug"]): dict(r)
        for r in query(
            conn,
            "SELECT cipher_slug, COUNT(*) n, SUM(verified) v FROM test_vectors GROUP BY cipher_slug",
        )
    }
    components = {
        str(r["cipher_slug"]): int(r["n"])
        for r in query(conn, "SELECT cipher_slug, COUNT(*) n FROM components GROUP BY cipher_slug")
    }
    probability_types = ",".join("?" for _ in PROBABILITY_ATTACK_TYPES)
    attacks = {
        str(r["cipher_slug"]): dict(r)
        for r in query(
            conn,
            "SELECT cipher_slug, COUNT(*) n, SUM(verified) v, "
            "SUM(CASE WHEN probability_log2 IS NOT NULL THEN 1 ELSE 0 END) probability, "
            f"SUM(CASE WHEN attack_type IN ({probability_types}) THEN 1 ELSE 0 END) probability_expected, "
            f"SUM(CASE WHEN attack_type IN ({probability_types}) AND probability_log2 IS NOT NULL THEN 1 ELSE 0 END) probability_relevant_filled, "
            "SUM(CASE WHEN rounds_broken IS NULL AND distinguisher_rounds IS NULL THEN 1 ELSE 0 END) missing_rounds, "
            "MAX(year) latest_year FROM attacks GROUP BY cipher_slug",
            PROBABILITY_ATTACK_TYPES * 2,
        )
    }
    papers_by_source = {
        str(r["cipher_slug"]): int(r["n"])
        for r in query(
            conn,
            "SELECT a.cipher_slug, COUNT(DISTINCT p.slug) n FROM attacks a "
            "JOIN papers p ON p.slug=a.source_slug GROUP BY a.cipher_slug",
        )
    }
    capability_map: Dict[str, List[str]] = {}
    for row in capabilities.matrix():
        if str(row.get("status", "")).startswith("implemented"):
            capability_map.setdefault(row["cipher"], []).append(row["method"])

    rows: List[Dict[str, Any]] = []
    for cipher in ciphers:
        slug = str(cipher["slug"])
        a = attacks.get(slug, {})
        v = vectors.get(slug, {})
        try:
            standards = len(kb.standards_for_cipher(conn, slug, str(cipher.get("name") or slug)))
        except Exception:
            standards = 0
        rows.append({
            "cipher": slug,
            "name": cipher.get("name"),
            "family": cipher.get("family"),
            "variants": query_one(conn, "SELECT COUNT(*) n FROM cipher_variants WHERE cipher_slug=?", (slug,))["n"],
            "components": components.get(slug, 0),
            "vectors": int(v.get("n") or 0),
            "verified_vectors": int(v.get("v") or 0),
            "attacks": int(a.get("n") or 0),
            "verified_attacks": int(a.get("v") or 0),
            "probability_filled": int(a.get("probability") or 0),
            "probability_expected": int(a.get("probability_expected") or 0),
            "probability_relevant_filled": int(a.get("probability_relevant_filled") or 0),
            "missing_rounds": int(a.get("missing_rounds") or 0),
            "latest_attack_year": a.get("latest_year"),
            "linked_papers": papers_by_source.get(slug, 0),
            "standards": standards,
            "methods": capability_map.get(slug, []),
        })

    attack_fields = {
        "total": query_one(conn, "SELECT COUNT(*) n FROM attacks")["n"],
        "with_source": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE source_slug IS NOT NULL")["n"],
        "with_year": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE year IS NOT NULL")["n"],
        "with_rounds": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE rounds_broken IS NOT NULL OR distinguisher_rounds IS NOT NULL")["n"],
        "with_model": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE model IS NOT NULL AND model<>''")["n"],
        "with_access_model": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE access_model IS NOT NULL AND access_model<>''")["n"],
        "with_balanced_bits": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE balanced_bits IS NOT NULL")["n"],
        "with_time": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE time_log2 IS NOT NULL")["n"],
        "with_data": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE data_log2 IS NOT NULL")["n"],
        "with_memory": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE memory_log2 IS NOT NULL")["n"],
        "with_probability": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE probability_log2 IS NOT NULL")["n"],
        "probability_relevant": query_one(
            conn,
            f"SELECT COUNT(*) n FROM attacks WHERE attack_type IN ({probability_types})",
            PROBABILITY_ATTACK_TYPES,
        )["n"],
        "probability_relevant_filled": query_one(
            conn,
            f"SELECT COUNT(*) n FROM attacks WHERE probability_log2 IS NOT NULL AND attack_type IN ({probability_types})",
            PROBABILITY_ATTACK_TYPES,
        )["n"],
        "verified": query_one(conn, "SELECT COUNT(*) n FROM attacks WHERE verified=1")["n"],
    }
    paper_fields = {
        "total": query_one(conn, "SELECT COUNT(*) n FROM papers")["n"],
        "with_year": query_one(conn, "SELECT COUNT(*) n FROM papers WHERE year IS NOT NULL AND year>0")["n"],
        "with_url": query_one(conn, "SELECT COUNT(*) n FROM papers WHERE url IS NOT NULL AND url<>''")["n"],
        "with_abstract": query_one(conn, "SELECT COUNT(*) n FROM papers WHERE abstract IS NOT NULL AND LENGTH(abstract)>=80")["n"],
    }
    standard_fields = {
        "total": query_one(conn, "SELECT COUNT(*) n FROM standards")["n"],
        "with_url": query_one(conn, "SELECT COUNT(*) n FROM standards WHERE url IS NOT NULL AND url<>''")["n"],
        "verified": query_one(conn, "SELECT COUNT(*) n FROM standards WHERE verified=1")["n"],
    }
    return {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "ciphers": rows,
        "attack_fields": attack_fields,
        "paper_fields": paper_fields,
        "standard_fields": standard_fields,
        "summary": {
            "ciphers_without_verified_attack": sum(1 for r in rows if r["verified_attacks"] == 0),
            "ciphers_without_vectors": sum(1 for r in rows if r["vectors"] == 0),
            "ciphers_without_components": sum(1 for r in rows if r["components"] == 0),
            "ciphers_without_standard": sum(1 for r in rows if r["standards"] == 0),
            "ciphers_without_capability": sum(1 for r in rows if not r["methods"]),
        },
    }


def to_markdown(report: Dict[str, Any]) -> str:
    a = report["attack_fields"]
    p = report["paper_fields"]
    s = report["standard_fields"]
    summary = report["summary"]
    lines = [
        "# 知识库字段完整性报告",
        "",
        f"> 生成时间：{report.get('generated_at')}。这是维护视图，不是完整性证明。",
        "",
        "## 1. 总览",
        "",
        "| 指标 | 值 |",
        "| --- | ---: |",
        f"| 算法 | {len(report['ciphers'])} |",
        f"| 无已核验攻击的算法 | {summary['ciphers_without_verified_attack']} |",
        f"| 无测试向量的算法 | {summary['ciphers_without_vectors']} |",
        f"| 无组件的算法 | {summary['ciphers_without_components']} |",
        f"| 无标准的算法 | {summary['ciphers_without_standard']} |",
        f"| 无实现能力的算法 | {summary['ciphers_without_capability']} |",
        "",
        "## 2. 攻击记录字段",
        "",
        "| 字段 | 已填 | 总数 | 覆盖率 |",
        "| --- | ---: | ---: | ---: |",
    ]
    for key, label in (
        ("with_source", "source_slug"), ("with_year", "year"), ("with_rounds", "rounds"),
        ("with_model", "model"), ("with_access_model", "access_model"),
        ("with_balanced_bits", "balanced_bits"), ("with_time", "time_log2"), ("with_data", "data_log2"),
        ("with_memory", "memory_log2"), ("with_probability", "probability_log2"),
        ("verified", "verified"),
    ):
        value = a[key]
        total = a["total"]
        lines.append(f"| {label} | {value} | {total} | {(100.0*value/total if total else 0):.1f}% |")
    relevant = a["probability_relevant"]
    relevant_filled = a["probability_relevant_filled"]
    lines.append(
        f"| probability_log2（概率类攻击） | {relevant_filled} | {relevant} | "
        f"{(100.0*relevant_filled/relevant if relevant else 0):.1f}% |"
    )
    lines.extend([
        "",
        "> `probability_log2` 只对差分/线性/boomerang 等概率型攻击有意义；"
        "积分、立方、biclique、哈希碰撞/原像记录不要求该字段。"
        "零相关线性（相关性恒为 0）与神经差分（以准确率/优势衡量）也不在本表的概率分母内。",
        "",
        "## 3. 文献与标准字段",
        "",
        "| 对象 | 字段 | 已填 | 总数 |",
        "| --- | --- | ---: | ---: |",
        f"| papers | year | {p['with_year']} | {p['total']} |",
        f"| papers | url | {p['with_url']} | {p['total']} |",
        f"| papers | abstract≥80 | {p['with_abstract']} | {p['total']} |",
        f"| standards | url | {s['with_url']} | {s['total']} |",
        f"| standards | verified | {s['verified']} | {s['total']} |",
        "",
        "## 4. 按算法",
        "",
        "| 算法 | 变体 | 组件 | 向量 | 攻击 | 核验攻击 | 概率(类/预期) | 缺轮数 | 标准 | 方法 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ])
    for row in report["ciphers"]:
        lines.append(
            f"| {row['cipher']} | {row['variants']} | {row['components']} | "
            f"{row['verified_vectors']}/{row['vectors']} | {row['attacks']} | "
            f"{row['verified_attacks']} | {row['probability_relevant_filled']}/{row['probability_expected']} | "
            f"{row['missing_rounds']} | {row['standards']} | "
            f"{', '.join(row['methods']) or '-'} |"
        )
    lines.extend([
        "",
        "## 5. 维护建议",
        "",
        "- 先补 `no_verified_attack` 的算法的公开记录，再补 `probability_log2`/rounds。",
        "- 新增攻击记录时必须有 `source_slug`；外部索引记录先保持 `verified: false`。",
        "- 论文标题能匹配算法名的会进入图谱 `mentions` 边；全文抽取仍待扩展。",
        "",
    ])
    return "\n".join(lines)
