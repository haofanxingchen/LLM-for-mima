"""Literature coverage: year/category distribution and recency gaps.

The knowledge base deliberately contains a long tail of classic papers.  A
plain total count therefore hides whether the recent (2024+) literature is
actually covered.  This module reports the distribution by year, category and
subcategory, and highlights directions that only have pre-2024 entries.
"""

from __future__ import annotations

import datetime as dt
import sqlite3
from typing import Any, Dict, List, Optional, Sequence

from .db import query

CATEGORY_LABELS = {
    "1.1": "对称密码分析",
    "1.2": "Hash 分析",
    "1.3": "密码设计",
    "4": "AI / 自动研究",
    "benchmark-source": "基准攻击文献",
    "tool": "工具与代码",
    "inbox": "待分类",
}

SUBCATEGORY_LABELS = {
    "A": "差分 / 不可能差分 / 截断 / 高阶 / 旋转",
    "B": "线性 / 零相关 / 线性 hull",
    "C": "差分-线性",
    "D": "回旋镖 / 矩形 / 相关密钥",
    "E": "积分 / 立方",
    "F": "代数 / 可满足性 / 预计算",
    "G": "中间相遇 / 双线性 / 子空间",
    "H": "Hash 模函数 / 差分",
    "I": "固定点 / Super-Sbox",
    "J": "原像 / 第二原像",
    "K": "结构与设计（Feistel / ARX / Sponge / S 盒 / MDS）",
}

CATEGORY_ORDER = ["1.1", "1.2", "1.3", "4", "benchmark-source", "tool", "inbox"]
SUBCATEGORY_ORDER = list("ABCDEFGHIJK")


def _label_category(category: Optional[str]) -> str:
    category = category or "unclassified"
    return CATEGORY_LABELS.get(category, category)


def _label_subcategory(subcategory: Optional[str]) -> str:
    subcategory = subcategory or "-"
    return SUBCATEGORY_LABELS.get(subcategory, subcategory)


def _year_counts(rows: Sequence[sqlite3.Row], years: Sequence[int]) -> Dict[str, int]:
    counts = {str(year): 0 for year in years}
    for row in rows:
        year = row["year"]
        if year is not None and str(year) in counts:
            counts[str(year)] = int(row["n"])
    return counts


def paper_coverage(
    conn: sqlite3.Connection,
    start_year: int = 2024,
    end_year: Optional[int] = None,
    include_benchmark: bool = True,
    thin_threshold: int = 2,
) -> Dict[str, Any]:
    """Return literature coverage statistics for ``[start_year, end_year]``.

    ``include_benchmark=False`` excludes the large ``benchmark-source`` pool,
    which is useful when measuring curated methodology coverage rather than
    attack-benchmark breadth.
    """
    current_year = dt.date.today().year
    if end_year is None:
        end_year = current_year
    if end_year < start_year:
        raise ValueError("end_year must be >= start_year")
    # Do not report future years as gaps.
    report_end = min(end_year, current_year)
    years = list(range(start_year, report_end + 1))
    benchmark_clause = "" if include_benchmark else " AND category <> 'benchmark-source'"
    params = (start_year, report_end)

    totals = query(
        conn,
        f"SELECT COUNT(*) AS n FROM papers WHERE year BETWEEN ? AND ?{benchmark_clause}",
        params,
    )[0]["n"]
    all_total = query(conn, "SELECT COUNT(*) AS n FROM papers")[0]["n"]

    year_rows = query(
        conn,
        f"SELECT year, COUNT(*) AS n FROM papers WHERE year BETWEEN ? AND ?{benchmark_clause} "
        "GROUP BY year ORDER BY year",
        params,
    )
    benchmark_rows = query(
        conn,
        "SELECT year, COUNT(*) AS n FROM papers WHERE year BETWEEN ? AND ? "
        "AND category='benchmark-source' GROUP BY year ORDER BY year",
        params,
    )
    year_counts = _year_counts(year_rows, years)
    benchmark_counts = _year_counts(benchmark_rows, years)
    year_table = []
    for year in years:
        benchmark = benchmark_counts[str(year)] if include_benchmark else 0
        count = year_counts[str(year)]
        year_table.append(
            {
                "year": year,
                "count": count,
                "benchmark": benchmark,
                "curated": count - benchmark,
            }
        )

    category_rows = query(
        conn,
        f"SELECT category, COUNT(*) AS n, MAX(year) AS latest_year FROM papers "
        f"WHERE year BETWEEN ? AND ?{benchmark_clause} GROUP BY category ORDER BY n DESC",
        params,
    )
    category_counts = {str(r["category"] or "unclassified"): int(r["n"]) for r in category_rows}
    category_latest = {
        str(r["category"] or "unclassified"): r["latest_year"] for r in category_rows
    }
    category_table = []
    for category in CATEGORY_ORDER:
        recent_years = {
            str(year): query(
                conn,
                f"SELECT COUNT(*) AS n FROM papers WHERE category=? AND year=?{benchmark_clause}",
                (category, year),
            )[0]["n"]
            for year in years
        }
        if category not in category_counts and sum(recent_years.values()) == 0:
            continue
        category_table.append(
            {
                "category": category,
                "label": _label_category(category),
                "count": category_counts.get(category, 0),
                "latest_year": category_latest.get(category),
                "years": {str(year): int(recent_years[str(year)]) for year in years},
                "recent": int(sum(recent_years.values())),
            }
        )

    subcategory_rows = query(
        conn,
        f"SELECT category, subcategory, COUNT(*) AS n, MAX(year) AS latest_year FROM papers "
        f"WHERE year BETWEEN ? AND ?{benchmark_clause} "
        "GROUP BY category, subcategory ORDER BY category, subcategory",
        params,
    )
    subcategory_counts = {
        (str(r["category"] or "unclassified"), str(r["subcategory"] or "-")): int(r["n"])
        for r in subcategory_rows
    }
    subcategory_latest = {
        (str(r["category"] or "unclassified"), str(r["subcategory"] or "-")): r["latest_year"]
        for r in subcategory_rows
    }
    subcategory_table: List[Dict[str, Any]] = []
    for category in CATEGORY_ORDER:
        for subcategory in SUBCATEGORY_ORDER:
            key = (category, subcategory)
            recent = subcategory_counts.get(key, 0)
            if recent == 0:
                continue
            subcategory_table.append(
                {
                    "category": category,
                    "subcategory": subcategory,
                    "label": _label_subcategory(subcategory),
                    "count": recent,
                    "latest_year": subcategory_latest.get(key),
                }
            )

    # Directions present before the window but absent inside it are the most
    # actionable gaps: the KB has a seed entry, but no recent work to compare.
    all_subcategories = query(
        conn,
        "SELECT category, subcategory, COUNT(*) AS n, MAX(year) AS latest_year FROM papers "
        "WHERE category IN ('1.1','1.2','1.3') GROUP BY category, subcategory",
    )
    missing_recent: List[Dict[str, Any]] = []
    for row in all_subcategories:
        category = str(row["category"] or "unclassified")
        subcategory = str(row["subcategory"] or "-")
        if subcategory not in SUBCATEGORY_LABELS:
            continue
        if subcategory_counts.get((category, subcategory), 0) == 0:
            missing_recent.append(
                {
                    "category": category,
                    "subcategory": subcategory,
                    "label": _label_subcategory(subcategory),
                    "historical_count": int(row["n"]),
                    "latest_year": row["latest_year"],
                }
            )
    missing_recent.sort(
        key=lambda x: (CATEGORY_ORDER.index(x["category"]) if x["category"] in CATEGORY_ORDER else 99,
                       x["subcategory"])
    )

    thin_years = [
        {"year": row["year"], "count": row["count"]}
        for row in year_table
        if row["count"] < thin_threshold
    ]
    thin_categories = [
        {"category": row["category"], "label": row["label"], "count": row["count"]}
        for row in category_table
        if row["count"] < thin_threshold
    ]

    status_rows = query(
        conn,
        f"SELECT status, COUNT(*) AS n FROM papers WHERE year BETWEEN ? AND ?{benchmark_clause} "
        "GROUP BY status ORDER BY n DESC",
        params,
    )
    status_counts = {str(r["status"] or "unknown"): int(r["n"]) for r in status_rows}

    return {
        "start_year": start_year,
        "end_year": report_end,
        "requested_end_year": end_year,
        "include_benchmark": include_benchmark,
        "thin_threshold": thin_threshold,
        "total_papers": int(all_total),
        "recent_papers": int(totals),
        "recent_share": round(float(totals) / all_total, 4) if all_total else 0.0,
        "years": year_table,
        "categories": category_table,
        "subcategories": subcategory_table,
        "status": status_counts,
        "gaps": {
            "missing_subcategories": missing_recent,
            "thin_years": thin_years,
            "thin_categories": thin_categories,
        },
    }


def to_markdown(report: Dict[str, Any]) -> str:
    start = report["start_year"]
    end = report["end_year"]
    scope = "含基准文献" if report.get("include_benchmark") else "不含基准文献"
    lines = [
        f"# 文献覆盖报告（{start}–{end}，{scope}）",
        "",
        "> 由 `symagent coverage` 生成。统计只反映知识库条目，不代表已经读完或核验原文。",
        "",
        f"- 文献总数：**{report['total_papers']}**",
        f"- 窗口内文献：**{report['recent_papers']}**（{report['recent_share'] * 100:.1f}%）",
        f"- 薄弱年份阈值：< {report['thin_threshold']} 条",
        "",
        "## 年度分布",
        "",
        "| 年份 | 全部 | 其中基准 | 非基准 | 判断 |",
        "| ---: | ---: | ---: | ---: | :--- |",
    ]
    thin_years = {row["year"] for row in report["gaps"]["thin_years"]}
    for row in report["years"]:
        flag = "偏少" if row["year"] in thin_years else "正常"
        lines.append(
            f"| {row['year']} | {row['count']} | {row['benchmark']} | {row['curated']} | {flag} |"
        )

    lines += [
        "",
        "## 方向分布",
        "",
        "| 类别 | 名称 | "
        + " | ".join(str(row["year"]) for row in report["years"])
        + " | 合计 | 最近年份 |",
        "| :--- | :--- | "
        + " | ".join("---:" for _ in report["years"])
        + " | ---: | ---: |",
    ]
    for row in report["categories"]:
        per_year = " | ".join(
            str(row["years"].get(str(year["year"]), 0)) for year in report["years"]
        )
        lines.append(
            f"| {row['category']} | {row['label']} | {per_year} | {row['recent']} | "
            f"{row['latest_year'] or '-'} |"
        )

    lines += [
        "",
        "## 近年缺口（有历史条目、窗口内为 0）",
        "",
    ]
    missing = report["gaps"]["missing_subcategories"]
    if not missing:
        lines.append("- 未发现结构性缺口。")
    else:
        lines += [
            "| 类别 | 子类 | 方向 | 历史条目 | 最近年份 |",
            "| :--- | :--- | :--- | ---: | ---: |",
        ]
        for row in missing:
            lines.append(
                f"| {row['category']} | {row['subcategory']} | {row['label']} | "
                f"{row['historical_count']} | {row['latest_year'] or '-'} |"
            )
        lines += [
            "",
            "这些方向应优先补充 2024 年以后的论文或方法记录；补录后需重新运行 "
            "`symagent ingest --prune` 与 `symagent validate`。",
        ]

    thin_categories = report["gaps"]["thin_categories"]
    if thin_categories:
        lines += ["", "### 条目偏少的类别", ""]
        for row in thin_categories:
            lines.append(f"- `{row['category']}` {row['label']}：{row['count']} 条")
    return "\n".join(lines) + "\n"
