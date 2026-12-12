"""Adaptive research context packs ("knowledge packs") for the LLM core.

Instead of dumping whole tables into a prompt, this module assembles a
token/character-budgeted, provenance-aware pack for one research target:

    task + capabilities + cipher profile + verified benchmarks + gap radar
    + recent experiments + research memory + related papers + standards
    + code templates + claim contract

The design is directly inspired by MechCrypto's adaptively loaded
cryptographic knowledge packs and KryptoPilot's knowledge-augmented agent; the
important difference is that every item keeps its verification status and
source, so the LLM can distinguish facts from hypotheses.
"""

from __future__ import annotations

import datetime as dt
import re
import sqlite3
from typing import Any, Dict, Iterable, List, Optional

from .. import capabilities, graph, kb, memory
from ..contracts import contract_for
from ..db import jload, query
from . import pipeline


def _fmt(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


def _clip(text: str, limit: int) -> str:
    text = " ".join(str(text or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


def _infer_cipher(conn: sqlite3.Connection, text: str) -> Optional[str]:
    text_l = (text or "").lower()
    if not text_l:
        return None
    best: Optional[tuple] = None
    for row in query(conn, "SELECT slug, name FROM ciphers"):
        for candidate in (str(row["name"]), str(row["slug"])):
            candidate_l = candidate.lower()
            if len(candidate_l) < 3 or candidate_l not in text_l:
                continue
            # Prefer the longest match to avoid e.g. "DES" inside another word.
            if re.search(rf"(?<![a-z0-9]){re.escape(candidate_l)}(?![a-z0-9])", text_l):
                score = len(candidate_l)
                if best is None or score > best[0]:
                    best = (score, str(row["slug"]))
    return best[1] if best else None


def _capability_rows(cipher: Optional[str], method: Optional[str]) -> List[Dict[str, Any]]:
    rows = capabilities.matrix()
    if cipher:
        rows = [r for r in rows if r["cipher"] == cipher]
    if method:
        rows = [r for r in rows if r["method"] == method]
    return rows


def _standard_rows(conn: sqlite3.Connection, cipher: Optional[str]) -> List[Dict[str, Any]]:
    if not cipher:
        return []
    row = query(
        conn, "SELECT slug,name FROM ciphers WHERE slug=?", (cipher,)
    )
    name = str(row[0]["name"]) if row else cipher
    try:
        return kb.standards_for_cipher(conn, cipher, name)
    except Exception:
        return []


def _attack_rows(conn: sqlite3.Connection, cipher: Optional[str],
                 method: Optional[str], limit: int = 10) -> List[Dict[str, Any]]:
    sql = (
        "SELECT a.*, p.title AS source_title, p.year AS source_year, p.url AS source_url "
        "FROM attacks a LEFT JOIN papers p ON p.slug=a.source_slug WHERE 1=1"
    )
    params: list = []
    if cipher:
        sql += " AND a.cipher_slug=?"
        params.append(cipher)
    if method:
        # linear records sometimes use ``linear``; hull records use the base
        # differential/linear attack type.
        attack_type = method.replace("-hull", "")
        sql += " AND a.attack_type=?"
        params.append(attack_type)
    sql += (
        " ORDER BY a.verified DESC, COALESCE(a.rounds_broken,a.distinguisher_rounds) DESC, "
        "a.year DESC LIMIT ?"
    )
    params.append(max(1, int(limit)))
    return [dict(r) for r in query(conn, sql, params)]


def _paper_rows(conn: sqlite3.Connection, cipher: Optional[str], method: Optional[str],
                goal: Optional[str], limit: int = 8) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    seen: set = set()
    if cipher:
        # Attack-source papers are the most reliable cipher links.
        for row in query(
            conn,
            "SELECT DISTINCT p.* FROM papers p JOIN attacks a ON a.source_slug=p.slug "
            "WHERE a.cipher_slug=? AND p.year IS NOT NULL ORDER BY p.year DESC LIMIT ?",
            (cipher, limit),
        ):
            item = dict(row)
            if item["slug"] not in seen:
                seen.add(item["slug"])
                rows.append(item)
        patterns = [f"%{cipher}%"]
        if method:
            patterns.append(f"%{method}%")
        where = " OR ".join(
            "(LOWER(title) LIKE ? OR LOWER(COALESCE(abstract,'')) LIKE ? OR LOWER(COALESCE(tags,'')) LIKE ?)"
            for _ in patterns
        )
        params: list = []
        for pattern in patterns:
            params.extend([pattern, pattern, pattern])
        params.append(limit)
        try:
            paper_rows = query(
                conn,
                f"SELECT * FROM papers WHERE {where} ORDER BY year DESC LIMIT ?",
                params,
            )
        except sqlite3.OperationalError:
            paper_rows = []
        for row in paper_rows:
            item = dict(row)
            if item["slug"] not in seen:
                seen.add(item["slug"])
                rows.append(item)
    if goal and len(rows) < limit:
        try:
            search = kb.search(conn, goal, limit=limit)
        except Exception:
            search = {}
        for item in search.get("papers", []):
            slug = item.get("slug")
            if not slug or slug in seen:
                continue
            full = query(conn, "SELECT * FROM papers WHERE slug=?", (slug,))
            if full:
                rows.append(dict(full[0]))
                seen.add(slug)
    return rows[:limit]


def _template_rows(conn: sqlite3.Connection, cipher: Optional[str],
                   method: Optional[str], limit: int = 6) -> List[Dict[str, Any]]:
    rows = [dict(r) for r in query(conn, "SELECT * FROM code_templates ORDER BY category, name")]
    scored: List[tuple] = []
    for item in rows:
        haystack = " ".join(
            str(item.get(k) or "") for k in ("name", "category", "language", "solver", "description", "tags", "path")
        ).lower()
        score = 0
        if cipher and cipher in haystack:
            score += 2
        if method and method in haystack:
            score += 1
        if str(item.get("solver") or "").lower() in ("sat", "milp", "smt", "cp-sat", "cpsat"):
            score += 1
        if score:
            scored.append((score, item))
    scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("slug"))))
    return [item for _, item in scored[:limit]]


def _method_rows(conn: sqlite3.Connection, cipher: Optional[str],
                 method: Optional[str], limit: int = 4) -> List[Dict[str, Any]]:
    if not cipher and not method:
        # Open-ended goals should not spend the whole context budget on a
        # generic method-card dump; the gap radar and papers are more useful.
        return []
    try:
        rows = kb.list_methods(conn)
    except Exception:
        return []
    scored: List[tuple] = []
    for item in rows:
        spec = item.get("spec") or {}
        haystack = " ".join(
            str(x or "") for x in (
                item.get("slug"), item.get("name"), item.get("name_en"),
                item.get("attack_type"), item.get("category"),
                spec.get("idea"), spec.get("applicable"), spec.get("related"),
            )
        ).lower()
        score = 0
        if method and method.lower() in haystack:
            score += 4
        if item.get("slug") == (method or "").lower():
            score += 3
        if cipher:
            cipher_row = kb.get_cipher(conn, cipher)
            structure = str((cipher_row or {}).get("structure") or "").lower()
            if structure and structure in haystack:
                score += 1
        if item.get("status") in ("implemented", "partial"):
            score += 1
        if score:
            scored.append((score, item))
    scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("slug"))))
    return [item for _, item in scored[:limit]]


def _experiment_rows(conn: sqlite3.Connection, cipher: Optional[str],
                     method: Optional[str], limit: int = 8) -> List[Dict[str, Any]]:
    return pipeline.list_experiments(conn, limit=limit, cipher=cipher, method=method)


def _gap_item(conn: sqlite3.Connection, cipher: Optional[str]) -> Optional[Dict[str, Any]]:
    if not cipher:
        return None
    try:
        report = graph.gaps(conn, cipher=cipher)
    except Exception:
        return None
    items = report.get("items") or []
    return items[0] if items else None


def _task_section(cipher: Optional[str], method: Optional[str], goal: Optional[str],
                  capability_rows: List[Dict[str, Any]]) -> str:
    lines = [
        "## 1. 任务与能力边界",
        "",
        f"- 目标算法：{cipher or '未指定（开放探索）'}",
        f"- 目标方法：{method or '未指定'}",
        f"- 研究目标：{_clip(goal or '未提供；请先澄清研究问题', 600)}",
        "",
        "平台能力（只使用 status=implemented* 的组合）：",
        "",
        "| 算法 | 方法 | 引擎 | 类型 | 验证器 | 状态 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    if not capability_rows:
        lines.append("| - | - | - | - | - | - |")
    for row in capability_rows:
        lines.append(
            f"| {row['cipher']} | {row['method']} | {row['engine']} | {row.get('kind')} | "
            f"{row.get('verifier') or '-'} | {row.get('status')} |"
        )
    lines.extend([
        "",
        "规则：`feasible` 不等于 `optimal`；`partial/timeout` 不等于成功；"
        "单特征不等于 hull；hull 下界不等于完整 hull；任何“首次/新颖”都必须独立查新。",
    ])
    return "\n".join(lines)


def _cipher_section(record: Optional[Dict[str, Any]]) -> str:
    if not record:
        return "## 2. 算法档案\n\n未指定算法；开放探索时先用 `symagent find` / `graph` 定位目标。"
    components = record.get("components") or []
    variants = record.get("variants") or []
    lines = [
        "## 2. 算法档案",
        "",
        f"- 名称：{record.get('name')}（`{record.get('slug')}`）",
        f"- 家族/结构：{record.get('family')} / {record.get('structure')}",
        f"- 分组/密钥：{record.get('block_bits')} / {record.get('key_bits')} bit；总轮数：{record.get('rounds')}",
        f"- 实现验证：{'通过' if record.get('verified') else '未验证'}；"
        f"测试向量：{len(record.get('test_vectors') or [])} 组",
        f"- 描述：{_clip(record.get('description') or '', 500)}",
        "",
        "变体：" + (", ".join(str(v.get('name')) for v in variants[:12]) or "-"),
        "",
        "组件：",
    ]
    if not components:
        lines.append("- -")
    for item in components[:12]:
        spec = item.get("spec") or {}
        props = item.get("properties") or {}
        extra = ""
        if item.get("kind") == "sbox" and spec.get("table"):
            extra = f"；table={spec.get('table')}"
        elif props:
            extra = f"；properties={_clip(str(props), 160)}"
        lines.append(f"- {item.get('kind')}: {item.get('name')}{extra}")
    return "\n".join(lines)


def _method_section(rows: List[Dict[str, Any]]) -> str:
    lines = ["## 3. 方法卡（可执行方法论）", ""]
    if not rows:
        lines.append("暂无匹配方法卡；见 `kb/methods/method-cards.yaml`。")
        return "\n".join(lines)
    for item in rows:
        spec = item.get("spec") or {}
        lines.append(
            f"- **{item.get('name')}** (`{item.get('slug')}`, {item.get('category') or '-'}, "
            f"{item.get('status') or '-'})"
        )
        if spec.get("idea"):
            lines.append(f"  - 核心：{_clip(str(spec.get('idea')), 220)}")
        workflow = spec.get("workflow") or []
        if workflow:
            lines.append("  - 流程：" + " → ".join(_clip(str(x), 80) for x in workflow[:4]))
        pitfalls = (spec.get("verification") or {}).get("pitfalls") or []
        if pitfalls:
            lines.append("  - 常见陷阱：" + "；".join(_clip(str(x), 90) for x in pitfalls[:3]))
        tools = spec.get("tools") or []
        if tools:
            lines.append("  - 工具：" + ", ".join(str(x) for x in tools[:6]))
    return "\n".join(lines)


def _benchmark_section(rows: List[Dict[str, Any]]) -> str:
    lines = [
        "## 4. 已验证攻击基准",
        "",
        "> 下表按目标方法过滤；不同攻击类型的轮数不可直接横向比较。",
        "",
        "| 轮数 | 类型 | 模型 | Time | Data | Memory | 概率/相关 | 年份 | 核验 | 出处 |",
        "| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    if not rows:
        lines.append("| - | - | - | - | - | - | - | - | - | 本地 KB 暂无记录 |")
        return "\n".join(lines)
    for row in rows:
        rounds = row.get("rounds_broken") or row.get("distinguisher_rounds")
        source = row.get("source_title") or row.get("source_slug") or "-"
        lines.append(
            f"| {rounds or '-'} | {row.get('attack_type') or '-'} | {row.get('model') or '-'} | "
            f"{_fmt(row.get('time_log2'))} | {_fmt(row.get('data_log2'))} | {_fmt(row.get('memory_log2'))} | "
            f"{_fmt(row.get('probability_log2'))} | {_fmt(row.get('year'))} | "
            f"{'✅' if row.get('verified') else '⚠️未核验'} | {_clip(str(source), 70)} |"
        )
    lines.append("")
    lines.append("> 这些是文献/索引中的记录，不是平台已经复现的结果；`verified` 只表示出处/指标已核对。")
    return "\n".join(lines)


def _gap_section(item: Optional[Dict[str, Any]]) -> str:
    if not item:
        return "## 5. 缺口雷达\n\n未指定算法；可用 `symagent gaps` 查看全局优先级。"
    flags = item.get("flags") or []
    by_type = item.get("best_known_by_type") or {}
    by_type_text = ", ".join(
        f"{key}={value}" for key, value in sorted(by_type.items()) if value is not None
    ) or "-"
    lines = [
        "## 5. 缺口雷达",
        "",
        f"- 缺口分数：{item.get('score')}",
        f"- 已核验攻击：{item.get('verified_attacks')}/{item.get('total_attacks')}；"
        f"公开最佳（所有类型）：{_fmt(item.get('best_known_rounds'))}",
        f"- 分方法公开区分器轮数：{by_type_text}",
        f"- 平台最佳（completed）：{(item.get('best_experiment') or {}).get('rounds', '-')} 轮；"
        f"最近实验：{str(item.get('last_experiment') or '-')[:10]}",
        f"- 建议：{item.get('recommendation')}",
        "",
        "缺口 flags：" + (", ".join(f["id"] for f in flags) if flags else "无"),
    ]
    return "\n".join(lines)


def _experiment_section(rows: List[Dict[str, Any]]) -> str:
    lines = [
        "## 6. 平台近期实验",
        "",
        "| # | 算法/方法 | 状态 | 目标轮数 | 最佳轮数 | 概率/下界 | 报告 |",
        "| ---: | --- | --- | ---: | ---: | ---: | --- |",
    ]
    if not rows:
        lines.append("| - | - | - | - | - | - | 还没有相关实验 |")
        return "\n".join(lines)
    for row in rows:
        best = row.get("best_result") or {}
        rounds = best.get("rounds") or row.get("target_rounds")
        value = best.get("probability_log2")
        if value is None:
            value = best.get("log2_lower_bound")
        lines.append(
            f"| {row.get('id')} | {row.get('cipher_slug')}/{row.get('method')} | {row.get('status')} | "
            f"{_fmt(row.get('target_rounds'))} | {_fmt(rounds)} | {_fmt(value)} | "
            f"{_clip(str(row.get('report_path') or '-'), 50)} |"
        )
    return "\n".join(lines)


def _memory_section(rows: List[Dict[str, Any]]) -> str:
    lines = ["## 7. 研究记忆（可复用经验）", ""]
    if not rows:
        lines.append("暂无记忆；运行 `symagent memory-sync` 从历史实验/计划提炼。")
        return "\n".join(lines)
    for item in rows:
        lines.append(
            f"- **[{item.get('kind')}] {item.get('title')}**（置信度 {item.get('confidence')}）"
        )
        body = _clip(item.get("body") or "", 280)
        if body:
            lines.append(f"  - {body}")
    return "\n".join(lines)


def _paper_section(rows: List[Dict[str, Any]]) -> str:
    lines = ["## 8. 相关文献", ""]
    if not rows:
        lines.append("暂无相关文献；可用 `symagent frontier` 或 `symagent update` 补充。")
        return "\n".join(lines)
    for item in rows:
        lines.append(
            f"- **{item.get('title')}** ({item.get('year') or '?'}, {item.get('venue') or '-'})"
            f" `{item.get('category') or '-'}`"
        )
        abstract = _clip(item.get("abstract") or "", 420)
        if abstract:
            lines.append(f"  - {abstract}")
        if item.get("url"):
            lines.append(f"  - {item['url']}")
    return "\n".join(lines)


def _standard_section(rows: List[Dict[str, Any]]) -> str:
    lines = ["## 9. 标准/设计规范", ""]
    if not rows:
        lines.append("未关联标准；建议在 `kb/standards/standards.yaml` 补条目。")
        return "\n".join(lines)
    for item in rows:
        lines.append(
            f"- {item.get('standard_id') or item.get('slug')} — {item.get('title')} "
            f"({item.get('organization') or '-'}, {item.get('year') or '?'})"
        )
    return "\n".join(lines)


def _template_section(rows: List[Dict[str, Any]]) -> str:
    lines = ["## 10. 可复用代码/工具模板", ""]
    if not rows:
        lines.append("暂无匹配模板；见 `kb/code/templates.yaml`。")
        return "\n".join(lines)
    for item in rows:
        lines.append(
            f"- **{item.get('name')}** [{item.get('solver') or item.get('category') or '-'}] "
            f"{_clip(str(item.get('description') or ''), 180)}"
        )
        if item.get("repo_url"):
            lines.append(f"  - {item['repo_url']}")
    return "\n".join(lines)


def _contract_section(cipher: Optional[str], method: Optional[str]) -> str:
    contract = contract_for(method or "differential", cipher)
    lines = [
        "## 11. 声明契约（写报告前必须检查）",
        "",
        f"- 契约类型：{contract.get('label')} (`{contract.get('claim_type')}`)",
        "- 允许：",
    ]
    for claim in contract.get("allowed", []):
        lines.append(f"  - {claim}")
    lines.append("- 禁止/需证据：")
    for claim in contract.get("forbidden", []):
        lines.append(f"  - {claim}")
    lines.append("")
    lines.append("检查命令：`symagent contract-check <experiment-id> --record`。")
    return "\n".join(lines)


def _provenance_section(conn: sqlite3.Connection, cipher: Optional[str]) -> str:
    stats = kb.stats(conn)
    lines = [
        "## 12. 数据来源与完整性",
        "",
        f"- KB：{stats.get('ciphers', 0)} 算法、{stats.get('papers', 0)} 文献、"
        f"{stats.get('attacks', 0)} 攻击记录、{stats.get('method_cards', 0)} 方法卡、"
        f"{stats.get('standards', 0)} 标准、{stats.get('test_vectors', 0)} 测试向量。",
    ]
    warnings = kb.validate(conn)
    related = [w for w in warnings if cipher and cipher in str(w.get("message", "")).lower()]
    lines.append(f"- 全库 validate：{sum(1 for w in warnings if w['level']=='error')} errors / "
                 f"{sum(1 for w in warnings if w['level']=='warn')} warnings。")
    if related:
        lines.append("- 与目标相关的 warning：")
        for warning in related[:6]:
            lines.append(f"  - [{warning['area']}] {warning['message']}")
    lines.append("")
    lines.append("> 未核验记录只能作为线索；任何数值结论必须来自独立复核/证据链。")
    return "\n".join(lines)


SECTION_BUILDERS = (
    ("task", 2600),
    ("cipher", 3400),
    ("methods", 2600),
    ("benchmarks", 3000),
    ("gap", 1800),
    ("contract", 1600),
    ("experiments", 2400),
    ("memory", 2200),
    ("papers", 4200),
    ("standards", 1400),
    ("templates", 1600),
    ("provenance", 1200),
)


def build(conn: sqlite3.Connection, cipher: Optional[str] = None,
          method: Optional[str] = None, goal: Optional[str] = None,
          budget_chars: int = 12000) -> Dict[str, Any]:
    """Build a budgeted knowledge pack for one target (or an open-ended goal)."""
    cipher = (cipher or "").lower() or _infer_cipher(conn, goal or "")
    method = (method or "").lower() or None
    budget_chars = max(2000, min(int(budget_chars), 60000))

    cipher_record = kb.get_cipher(conn, cipher) if cipher else None
    cap_rows = _capability_rows(cipher, method)
    if not cap_rows and cipher:
        cap_rows = _capability_rows(cipher, None)
    if not cap_rows:
        cap_rows = [r for r in capabilities.matrix() if str(r.get("status", "")).startswith("implemented")]

    values: Dict[str, str] = {
        "task": _task_section(cipher, method, goal, cap_rows),
        "cipher": _cipher_section(cipher_record),
        "methods": _method_section(_method_rows(conn, cipher, method)),
        "benchmarks": _benchmark_section(_attack_rows(conn, cipher, method, limit=10)),
        "gap": _gap_section(_gap_item(conn, cipher)),
        "experiments": _experiment_section(_experiment_rows(conn, cipher, method, limit=8)),
        "memory": _memory_section(memory.relevant(conn, cipher, method, limit=8)),
        "papers": _paper_section(_paper_rows(conn, cipher, method, goal, limit=8)),
        "standards": _standard_section(_standard_rows(conn, cipher)),
        "templates": _template_section(_template_rows(conn, cipher, method, limit=6)),
        "contract": _contract_section(cipher, method),
        "provenance": _provenance_section(conn, cipher),
    }

    header = (
        f"# SymAgent 研究上下文包\n\n"
        f"- 生成时间：{dt.datetime.now().isoformat(timespec='seconds')}\n"
        f"- 目标：{cipher or '开放探索'} / {method or '未指定'}\n"
        f"- 预算：{budget_chars} chars\n"
        f"- 说明：本包是检索视图；未核验记录不是事实，任何新结论必须走实验+复核+证据。\n\n"
    )
    remaining = budget_chars - len(header)
    sections: List[Dict[str, Any]] = []
    for key, cap in SECTION_BUILDERS:
        body = values.get(key) or ""
        if not body:
            continue
        if remaining <= 300:
            sections.append({"key": key, "body": "", "chars": 0, "truncated": True,
                             "reason": "budget exhausted"})
            continue
        allowed = max(0, min(cap, remaining - 2))  # reserve the section separator
        truncated = len(body) > allowed
        if truncated:
            body = body[: max(0, allowed - 1)].rstrip() + "…"
        sections.append({
            "key": key,
            "chars": len(body),
            "truncated": truncated,
            "body": body,
        })
        remaining -= len(body) + 2

    markdown = header + "\n\n".join(s["body"] for s in sections if s["body"])
    if len(markdown) > budget_chars:
        markdown = markdown[: max(0, budget_chars - 1)].rstrip() + "…"
    return {
        "ok": True,
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "cipher": cipher,
        "method": method,
        "goal": goal,
        "budget_chars": budget_chars,
        "char_count": len(markdown),
        "sections": sections,
        "markdown": markdown,
        "summary": _summary(cipher, method, cipher_record, cap_rows),
    }


def _summary(cipher: Optional[str], method: Optional[str],
             record: Optional[Dict[str, Any]], cap_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    implemented = [r for r in cap_rows if str(r.get("status", "")).startswith("implemented")]
    return {
        "cipher": cipher,
        "method": method,
        "cipher_known": bool(record),
        "capability_count": len(cap_rows),
        "implemented_count": len(implemented),
        "methods": sorted({r["method"] for r in implemented}),
        "engines": sorted({r["engine"] for r in implemented}),
    }


def to_prompt(pack: Dict[str, Any]) -> str:
    return (
        "以下是与当前研究目标最相关的平台知识包。把它当作检索结果，不要把它当作全部事实；"
        "未核验记录只能作为线索，任何“首次/新颖/密钥恢复”结论都必须有独立证据。\n\n"
        + str(pack.get("markdown") or "")
    )


def write(pack: Dict[str, Any], path: str) -> str:
    from pathlib import Path

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(str(pack.get("markdown") or ""), encoding="utf-8")
    return str(target)
