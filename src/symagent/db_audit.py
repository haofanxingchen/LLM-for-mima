"""Database health audit and safe maintenance for SymAgent.

The audit is intentionally conservative: it reports duplicate/overlapping
records instead of deleting them.  Only clearly safe operations are automated:

* ensure the schema's indexes exist;
* mark very old ``running`` experiments as ``abandoned``;
* rebuild the FTS index when its document count is stale;
* run ``PRAGMA optimize``.

No paper, attack, plan or evidence row is removed automatically.
"""

from __future__ import annotations

import datetime as dt
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import DATA_DIR, DB_PATH
from .db import SCHEMA, query, query_one


INDEX_NAMES = [
    "idx_attacks_cipher",
    "idx_attacks_source",
    "idx_attacks_year",
    "idx_cipher_variants_cipher",
    "idx_components_cipher",
    "idx_test_vectors_cipher",
    "idx_papers_category",
    "idx_papers_year",
    "idx_papers_url",
    "idx_standards_org",
    "idx_experiments_cipher",
    "idx_experiments_status",
    "idx_runs_experiment",
    "idx_results_experiment",
    "idx_events_experiment",
    "idx_plans_status",
    "idx_plans_hypothesis",
    "idx_plans_experiment",
    "idx_evidence_experiment",
    "idx_evidence_plan",
    "idx_llm_usage_created",
    "idx_memory_cipher",
    "idx_memory_kind",
    "idx_game_status",
    "idx_agent_sessions_status",
]

COUNT_TABLES = [
    "ciphers",
    "standards",
    "papers",
    "attacks",
    "code_templates",
    "method_cards",
    "skills",
    "experiments",
    "runs",
    "results",
    "events",
    "plans",
    "evidence",
    "llm_usage",
    "research_memory",
    "game_sessions",
    "agent_sessions",
    "tasks",
    "test_vectors",
]

FTS_TABLES = ["ciphers", "papers", "standards", "attacks", "code_templates", "method_cards", "skills", "tasks"]


def _one(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> Any:
    row = query_one(conn, sql, params)
    return row[0] if row else None


def _counts(conn: sqlite3.Connection) -> Dict[str, int]:
    return {table: int(_one(conn, f"SELECT COUNT(*) FROM {table}") or 0) for table in COUNT_TABLES}


def _paper_duplicates(conn: sqlite3.Connection) -> Dict[str, Any]:
    title_groups = []
    for row in query(
        conn,
        "SELECT lower(trim(title)) AS key, COUNT(*) AS n FROM papers "
        "GROUP BY lower(trim(title)) HAVING n > 1 ORDER BY n DESC, key",
    ):
        members = query(
            conn,
            "SELECT id,slug,title,year,venue,category,status,url FROM papers "
            "WHERE lower(trim(title))=? ORDER BY id",
            (row["key"],),
        )
        title_groups.append({"count": row["n"], "members": [dict(r) for r in members]})
    url_groups = []
    for row in query(
        conn,
        "SELECT url, COUNT(*) AS n FROM papers WHERE url IS NOT NULL AND url<>'' "
        "GROUP BY url HAVING n > 1 ORDER BY n DESC, url",
    ):
        members = query(
            conn,
            "SELECT id,slug,title,year,venue,category,status FROM papers WHERE url=? ORDER BY id",
            (row["url"],),
        )
        url_groups.append({"url": row["url"], "count": row["n"], "members": [dict(r) for r in members]})
    return {
        "title_groups": title_groups,
        "url_groups": url_groups,
        "title_groups_count": len(title_groups),
        "url_groups_count": len(url_groups),
    }


def _attack_duplicates(conn: sqlite3.Connection) -> Dict[str, Any]:
    exact_groups = []
    for row in query(
        conn,
        "SELECT cipher_slug,variant,attack_type,COALESCE(model,'') model,"
        "COALESCE(distinguisher_rounds,-1) dr,COALESCE(rounds_broken,-1) rb,"
        "COALESCE(total_rounds,-1) tr,COALESCE(time_log2,-1) time_log2,"
        "COALESCE(data_log2,-1) data_log2,COALESCE(memory_log2,-1) memory_log2,"
        "COALESCE(probability_log2,-1) probability_log2,COALESCE(source_slug,'') src,"
        "COALESCE(year,-1) year,verified,COUNT(*) n "
        "FROM attacks GROUP BY cipher_slug,variant,attack_type,model,dr,rb,tr,time_log2,"
        "data_log2,memory_log2,probability_log2,src,year,verified HAVING n > 1",
    ):
        exact_groups.append(dict(row))
    overlap_groups = []
    for row in query(
        conn,
        "SELECT cipher_slug,variant,attack_type,COALESCE(rounds_broken,-1) rb,COUNT(*) n "
        "FROM attacks GROUP BY cipher_slug,variant,attack_type,rb HAVING n > 1 "
        "ORDER BY n DESC, cipher_slug, attack_type",
    ):
        members = query(
            conn,
            "SELECT id,cipher_slug,variant,attack_type,model,rounds_broken,source_slug,year,"
            "time_log2,data_log2,verified FROM attacks "
            "WHERE cipher_slug=? AND variant IS ? AND attack_type=? "
            "AND COALESCE(rounds_broken,-1)=? ORDER BY id",
            (row["cipher_slug"], row["variant"], row["attack_type"], row["rb"]),
        )
        overlap_groups.append({"fingerprint": dict(row), "members": [dict(r) for r in members]})
    return {
        "exact_groups": exact_groups,
        "exact_groups_count": len(exact_groups),
        "overlap_groups": overlap_groups,
        "overlap_groups_count": len(overlap_groups),
    }


def _orphans(conn: sqlite3.Connection) -> Dict[str, int]:
    checks = {
        "attacks_missing_cipher": (
            "SELECT COUNT(*) FROM attacks a LEFT JOIN ciphers c ON c.slug=a.cipher_slug "
            "WHERE c.slug IS NULL"
        ),
        "attacks_missing_source": (
            "SELECT COUNT(*) FROM attacks a LEFT JOIN papers p ON p.slug=a.source_slug "
            "WHERE a.source_slug IS NOT NULL AND p.slug IS NULL"
        ),
        "variants_missing_cipher": (
            "SELECT COUNT(*) FROM cipher_variants v LEFT JOIN ciphers c ON c.slug=v.cipher_slug "
            "WHERE c.slug IS NULL"
        ),
        "components_missing_cipher": (
            "SELECT COUNT(*) FROM components x LEFT JOIN ciphers c ON c.slug=x.cipher_slug "
            "WHERE c.slug IS NULL"
        ),
        "vectors_missing_cipher": (
            "SELECT COUNT(*) FROM test_vectors v LEFT JOIN ciphers c ON c.slug=v.cipher_slug "
            "WHERE c.slug IS NULL"
        ),
        "runs_missing_experiment": (
            "SELECT COUNT(*) FROM runs r LEFT JOIN experiments e ON e.id=r.experiment_id "
            "WHERE e.id IS NULL"
        ),
        "results_missing_experiment": (
            "SELECT COUNT(*) FROM results r LEFT JOIN experiments e ON e.id=r.experiment_id "
            "WHERE e.id IS NULL"
        ),
        "plans_missing_experiment": (
            "SELECT COUNT(*) FROM plans p LEFT JOIN experiments e ON e.id=p.experiment_id "
            "WHERE p.experiment_id IS NOT NULL AND e.id IS NULL"
        ),
        "evidence_missing_plan": (
            "SELECT COUNT(*) FROM evidence e LEFT JOIN plans p ON p.id=e.plan_id "
            "WHERE e.plan_id IS NOT NULL AND p.id IS NULL"
        ),
        "evidence_missing_experiment": (
            "SELECT COUNT(*) FROM evidence e LEFT JOIN experiments x ON x.id=e.experiment_id "
            "WHERE e.experiment_id IS NOT NULL AND x.id IS NULL"
        ),
    }
    return {name: int(_one(conn, sql) or 0) for name, sql in checks.items()}


def _nulls(conn: sqlite3.Connection) -> Dict[str, Dict[str, int]]:
    specs = {
        "papers": ["year", "url", "category", "subcategory", "abstract", "status"],
        "attacks": ["rounds_broken", "distinguisher_rounds", "source_slug", "verified"],
        "experiments": ["finished_at", "best_result_json", "report_path"],
        "evidence": ["sha256", "signature", "key_id"],
    }
    out: Dict[str, Dict[str, int]] = {}
    for table, columns in specs.items():
        out[table] = {
            column: int(_one(conn, f"SELECT COUNT(*) FROM {table} WHERE {column} IS NULL") or 0)
            for column in columns
        }
    return out


def _fts(conn: sqlite3.Connection) -> Dict[str, Any]:
    present = bool(_one(
        conn,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='search_docs'",
    ))
    if not present:
        return {"present": False, "expected": 0, "actual": 0, "ok": False}
    expected = sum(int(_one(conn, f"SELECT COUNT(*) FROM {table}") or 0) for table in FTS_TABLES)
    actual = int(_one(conn, "SELECT COUNT(*) FROM search_docs") or 0)
    return {
        "present": True,
        "expected": expected,
        "actual": actual,
        "ok": expected == actual,
        "tables": FTS_TABLES,
    }


def _indexes(conn: sqlite3.Connection) -> Dict[str, Any]:
    present = {
        row["name"]
        for row in query(conn, "SELECT name FROM sqlite_master WHERE type='index'")
    }
    missing = [name for name in INDEX_NAMES if name not in present]
    return {"expected": len(INDEX_NAMES), "present": len(INDEX_NAMES) - len(missing), "missing": missing}


def _state(conn: sqlite3.Connection) -> Dict[str, Any]:
    stale = [
        dict(r)
        for r in query(
            conn,
            "SELECT id,slug,status,started_at FROM experiments WHERE status='running' "
            "AND (started_at IS NULL OR julianday(started_at) < julianday('now','-30 minutes')) "
            "ORDER BY id",
        )
    ]
    return {
        "stale_running": stale,
        "stale_running_count": len(stale),
        "abandoned_experiments": int(_one(
            conn, "SELECT COUNT(*) FROM experiments WHERE status='abandoned'"
        ) or 0),
        "experiments_without_report": int(_one(
            conn, "SELECT COUNT(*) FROM experiments WHERE report_path IS NULL"
        ) or 0),
        "experiments_without_best_result": int(_one(
            conn, "SELECT COUNT(*) FROM experiments WHERE best_result_json IS NULL"
        ) or 0),
        "unsigned_evidence": int(_one(
            conn, "SELECT COUNT(*) FROM evidence WHERE signature IS NULL"
        ) or 0),
        "evidence_without_sha256": int(_one(
            conn, "SELECT COUNT(*) FROM evidence WHERE sha256 IS NULL"
        ) or 0),
    }


def audit(conn: sqlite3.Connection) -> Dict[str, Any]:
    database_row = query_one(conn, "PRAGMA database_list")
    db_path = Path(database_row["file"]) if database_row and database_row["file"] else Path(DB_PATH)
    wal_path = Path(str(db_path) + "-wal")
    size = db_path.stat().st_size if db_path.exists() else 0
    wal_size = wal_path.stat().st_size if wal_path.exists() else 0
    integrity = str(_one(conn, "PRAGMA integrity_check") or "unknown")
    fk_errors = [tuple(r) for r in query(conn, "PRAGMA foreign_key_check")]
    duplicates = {
        "papers": _paper_duplicates(conn),
        "attacks": _attack_duplicates(conn),
    }
    orphans = _orphans(conn)
    state = _state(conn)
    fts = _fts(conn)
    indexes = _indexes(conn)
    counts = _counts(conn)
    from .kb import _load_aliases

    aliases = _load_aliases()
    paper_slugs = {str(r["slug"]) for r in query(conn, "SELECT slug FROM papers")}
    resolved_aliases = {a: c for a, c in aliases.items() if c in paper_slugs}
    dangling_aliases = sorted(set(aliases) - set(resolved_aliases))

    issues: List[Dict[str, Any]] = []
    if integrity != "ok":
        issues.append({"severity": "error", "code": "integrity", "message": integrity})
    if fk_errors:
        issues.append({
            "severity": "error",
            "code": "foreign_keys",
            "message": f"{len(fk_errors)} foreign-key violations",
        })
    if not fts["ok"]:
        issues.append({
            "severity": "error",
            "code": "fts_count",
            "message": f"FTS docs {fts['actual']} != expected {fts['expected']}",
        })
    for name, n in orphans.items():
        if n:
            issues.append({"severity": "error", "code": name, "message": f"{n} orphan rows"})
    if indexes["missing"]:
        issues.append({
            "severity": "warn",
            "code": "missing_indexes",
            "message": f"{len(indexes['missing'])} missing indexes",
        })
    if duplicates["papers"]["title_groups_count"]:
        issues.append({
            "severity": "warn",
            "code": "paper_title_duplicates",
            "message": f"{duplicates['papers']['title_groups_count']} duplicate paper titles",
        })
    if duplicates["papers"]["url_groups_count"]:
        issues.append({
            "severity": "warn",
            "code": "paper_url_duplicates",
            "message": f"{duplicates['papers']['url_groups_count']} duplicate paper URLs",
        })
    if duplicates["attacks"]["overlap_groups_count"]:
        issues.append({
            "severity": "info",
            "code": "attack_overlap",
            "message": (
                f"{duplicates['attacks']['overlap_groups_count']} attack groups share "
                "cipher/type/rounds but are not exact duplicates; review models/sources"
            ),
        })
    if state["stale_running_count"]:
        issues.append({
            "severity": "warn",
            "code": "stale_running",
            "message": f"{state['stale_running_count']} stale running experiments",
        })
    if state["unsigned_evidence"]:
        issues.append({
            "severity": "warn",
            "code": "unsigned_evidence",
            "message": f"{state['unsigned_evidence']} evidence rows without signature",
        })
    if state["experiments_without_report"]:
        issues.append({
            "severity": "info",
            "code": "missing_report",
            "message": f"{state['experiments_without_report']} experiments have no report path",
        })
    if dangling_aliases:
        issues.append({
            "severity": "warn",
            "code": "dangling_alias",
            "message": f"{len(dangling_aliases)} aliases point to a missing canonical paper",
        })

    return {
        "ok": not any(item["severity"] == "error" for item in issues),
        "db": {
            "path": str(db_path),
            "size_bytes": size,
            "wal_size_bytes": wal_size,
            "integrity": integrity,
            "foreign_key_errors": len(fk_errors),
            "journal_mode": str(_one(conn, "PRAGMA journal_mode") or ""),
            "page_count": int(_one(conn, "PRAGMA page_count") or 0),
            "free_pages": int(_one(conn, "PRAGMA freelist_count") or 0),
        },
        "counts": counts,
        "fts": fts,
        "indexes": indexes,
        "aliases": {
            "configured": len(aliases),
            "resolved": len(resolved_aliases),
            "dangling": dangling_aliases,
        },
        "duplicates": duplicates,
        "orphans": orphans,
        "nulls": _nulls(conn),
        "state": state,
        "issues": issues,
    }


def describe(report: Dict[str, Any]) -> str:
    db = report["db"]
    lines = [
        "SymAgent DB audit",
        f"  path: {db['path']}",
        f"  size: {db['size_bytes'] / 1024 / 1024:.2f} MiB (+WAL {db['wal_size_bytes'] / 1024:.1f} KiB)",
        f"  integrity: {db['integrity']}  foreign-key errors: {db['foreign_key_errors']}",
        f"  journal: {db['journal_mode']}  pages: {db['page_count']}  free: {db['free_pages']}",
        "",
        "  " + "  ".join(f"{k}={v}" for k, v in report["counts"].items()),
        f"  FTS: {report['fts']['actual']}/{report['fts']['expected']} docs"
        f" ({'ok' if report['fts']['ok'] else 'stale'})",
        f"  indexes: {report['indexes']['present']}/{report['indexes']['expected']} present",
        f"  paper aliases: {report['aliases']['resolved']}/{report['aliases']['configured']} resolved",
        f"  duplicate paper titles: {report['duplicates']['papers']['title_groups_count']}"
        f"  duplicate URLs: {report['duplicates']['papers']['url_groups_count']}",
        f"  attack overlap groups: {report['duplicates']['attacks']['overlap_groups_count']}"
        f"  exact attack duplicates: {report['duplicates']['attacks']['exact_groups_count']}",
        f"  stale running: {report['state']['stale_running_count']}"
        f"  unsigned evidence: {report['state']['unsigned_evidence']}",
    ]
    if report["indexes"]["missing"]:
        lines.append("  missing indexes: " + ", ".join(report["indexes"]["missing"]))
    if report["issues"]:
        lines.append("")
        lines.append("  issues:")
        for issue in report["issues"]:
            lines.append(f"    [{issue['severity']}] {issue['code']}: {issue['message']}")
    else:
        lines.append("")
        lines.append("  issues: none")
    return "\n".join(lines)


def to_markdown(report: Dict[str, Any]) -> str:
    db = report["db"]
    lines = [
        "# SymAgent 数据库审计",
        "",
        f"- 数据库：`{db['path']}`",
        f"- 大小：{db['size_bytes'] / 1024 / 1024:.2f} MiB（WAL {db['wal_size_bytes'] / 1024:.1f} KiB）",
        f"- integrity：`{db['integrity']}`",
        f"- 外键错误：{db['foreign_key_errors']}",
        f"- journal：`{db['journal_mode']}`",
        "",
        "## 记录数",
        "",
        "| 表 | 记录数 |",
        "| --- | ---: |",
    ]
    for name, count in report["counts"].items():
        lines.append(f"| `{name}` | {count} |")
    lines += [
        "",
        "## 健康检查",
        "",
        f"- FTS：{report['fts']['actual']} / {report['fts']['expected']}（{'ok' if report['fts']['ok'] else 'stale'}）",
        f"- 索引：{report['indexes']['present']} / {report['indexes']['expected']}",
        f"- 论文别名：{report['aliases']['resolved']} / {report['aliases']['configured']} 已解析",
        f"- 论文标题重复组：{report['duplicates']['papers']['title_groups_count']}",
        f"- 论文 URL 重复组：{report['duplicates']['papers']['url_groups_count']}",
        f"- 攻击结果重叠组：{report['duplicates']['attacks']['overlap_groups_count']}",
        f"- 完全重复攻击组：{report['duplicates']['attacks']['exact_groups_count']}",
        f"- 陈旧 running 实验：{report['state']['stale_running_count']}",
        f"- 未签名证据：{report['state']['unsigned_evidence']}",
    ]
    if report["indexes"]["missing"]:
        lines += ["", "### 缺失索引", ""]
        for name in report["indexes"]["missing"]:
            lines.append(f"- `{name}`")
    if report["issues"]:
        lines += ["", "## 问题", "", "| 级别 | 代码 | 说明 |", "| --- | --- | --- |"]
        for issue in report["issues"]:
            lines.append(f"| {issue['severity']} | `{issue['code']}` | {issue['message']} |")
    else:
        lines += ["", "## 问题", "", "未发现结构性问题。"]
    if report["duplicates"]["papers"]["title_groups"]:
        lines += ["", "## 论文标题重复明细", ""]
        for group in report["duplicates"]["papers"]["title_groups"]:
            slugs = ", ".join(f"`{m['slug']}`" for m in group["members"])
            lines.append(f"- {group['members'][0]['title']}：{slugs}")
    return "\n".join(lines) + "\n"


def apply_safe_fixes(conn: sqlite3.Connection, fix_stale: bool = False,
                     fix_fts: bool = False, optimize: bool = True,
                     vacuum: bool = False) -> Dict[str, Any]:
    """Apply only conservative, reversible-ish maintenance operations."""
    report: Dict[str, Any] = {
        "schema": False, "stale": 0, "fts_rebuilt": False,
        "optimized": False, "vacuumed": False,
    }
    conn.executescript(SCHEMA)
    report["schema"] = True
    if fix_stale:
        stale = query(
            conn,
            "SELECT id FROM experiments WHERE status='running' "
            "AND (started_at IS NULL OR julianday(started_at) < julianday('now','-30 minutes'))",
        )
        for row in stale:
            conn.execute(
                "UPDATE experiments SET status='abandoned', finished_at=COALESCE(finished_at, ?), "
                "notes=COALESCE(notes,'') || ? WHERE id=?",
                (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                 "\n[db-audit] stale running experiment marked abandoned",
                 row["id"]),
            )
        report["stale"] = len(stale)
        conn.commit()
    if fix_fts:
        from .kb import rebuild_search_index

        rebuild_search_index(conn)
        report["fts_rebuilt"] = True
    if optimize:
        conn.execute("PRAGMA optimize")
        conn.commit()
        report["optimized"] = True
    if vacuum:
        conn.execute("VACUUM")
        conn.commit()
        report["vacuumed"] = True
    return report


def backup(conn: sqlite3.Connection, out: Optional[str] = None) -> Dict[str, Any]:
    """Create a consistent SQLite backup using the online backup API."""
    path = Path(out) if out else DATA_DIR / "backups" / (
        "symagent-" + dt.datetime.now().strftime("%Y%m%d-%H%M%S") + ".sqlite3"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    target = sqlite3.connect(str(path))
    try:
        conn.backup(target)
    finally:
        target.close()
    return {"path": str(path), "size_bytes": path.stat().st_size}
