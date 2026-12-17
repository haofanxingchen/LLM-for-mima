"""Capability/gap audit for the research platform itself.

The KB audit asks "what data is missing?".  This audit asks "what can the
platform actually execute, and which research stages are still manual?".
It is intentionally derived from the live capability registry, not prose.
"""

from __future__ import annotations

import datetime as dt
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import capabilities, kb
from .analysis import backends
from .config import ROOT
from .coverage_targets import TARGET_METHODS, required_targets
from .db import query, query_one


def _implemented_analysis() -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for row in capabilities.matrix():
        status = str(row.get("status") or "")
        method = str(row.get("method") or "")
        if not status.startswith("implemented"):
            continue
        if method in ("vector-verify", "component-check", "sample"):
            continue
        if status.endswith("empirical") and method != "hash-differential":
            continue
        out.setdefault(str(row["cipher"]), []).append(method)
    for slug in out:
        out[slug] = sorted(set(out[slug]))
    return out


def _empirical_ciphers() -> set:
    return {
        str(row["cipher"])
        for row in capabilities.matrix()
        if str(row.get("method") or "") == "sample"
        and "empirical" in str(row.get("status") or "")
    }


def _planner_ciphers() -> set:
    return {
        str(row["cipher"]) for row in capabilities.matrix()
        if str(row.get("engine") or "") == "method-planner"
        or str(row.get("status") or "") == "implemented-planner"
    }


def _scope_map() -> Dict[str, List[str]]:
    out: Dict[str, set] = {}
    for row in capabilities.matrix():
        if not str(row.get("status") or "").startswith("implemented"):
            continue
        scope = str(row.get("scope") or "").strip()
        if scope:
            out.setdefault(str(row["cipher"]), set()).add(scope)
    return {slug: sorted(scopes) for slug, scopes in out.items()}


def _target_status(methods: List[str], required: Optional[Dict[str, tuple]] = None) -> Dict[str, bool]:
    table = required if required is not None else TARGET_METHODS
    return {
        target: any(m in methods for m in variants)
        for target, variants in table.items()
    }


HASH_ATTACK_TYPES = {
    "collision",
    "preimage",
    "second-preimage",
    "pseudo-preimage",
    "freestart-collision",
    "free-start-collision",
    "herding",
}


def _attack_consistency(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Cheap arithmetic checks over attack rows, using variant sizes."""
    variants = {
        (r["cipher_slug"], r["name"]): dict(r)
        for r in query(conn, "SELECT * FROM cipher_variants")
    }
    ciphers = {r["slug"]: dict(r) for r in query(conn, "SELECT * FROM ciphers")}
    issues: List[Dict[str, Any]] = []

    def add(row: Dict[str, Any], kind: str, detail: str) -> None:
        issues.append({
            "id": row["id"],
            "cipher": row["cipher_slug"],
            "variant": row.get("variant"),
            "attack_type": row.get("attack_type"),
            "kind": kind,
            "detail": detail,
        })

    rows = [dict(r) for r in query(conn, "SELECT * FROM attacks ORDER BY id")]
    for row in rows:
        variant = variants.get((row["cipher_slug"], row.get("variant")))
        cipher = ciphers.get(row["cipher_slug"], {})
        key_bits = (variant or {}).get("key_bits") or cipher.get("key_bits")
        block_bits = (variant or {}).get("block_bits") or cipher.get("block_bits")
        attack_type = str(row.get("attack_type") or "")
        if row.get("probability_log2") is not None and row["probability_log2"] > 0:
            add(row, "probability_positive", f"probability_log2={row['probability_log2']}")
        if row.get("rounds_broken") and row.get("total_rounds") and row["rounds_broken"] > row["total_rounds"]:
            add(row, "rounds_over_total", f"{row['rounds_broken']}>{row['total_rounds']}")
        if (row.get("distinguisher_rounds") and row.get("rounds_broken")
                and row["distinguisher_rounds"] > row["rounds_broken"]):
            add(row, "distinguisher_over_broken",
                f"{row['distinguisher_rounds']}>{row['rounds_broken']}")
        if (variant and variant.get("rounds")
                and row.get("rounds_broken") and row["rounds_broken"] > variant["rounds"]):
            add(row, "rounds_over_variant", f"{row['rounds_broken']}>{variant['rounds']}")
        for name in ("time_log2", "data_log2", "memory_log2"):
            if row.get(name) is not None and row[name] < 0:
                add(row, "negative_field", f"{name}={row[name]}")
        if (attack_type not in HASH_ATTACK_TYPES and key_bits and block_bits
                and row.get("time_log2") is not None and row["time_log2"] >= key_bits):
            add(row, "time_no_gain", f"time={row['time_log2']} >= key={key_bits}")
        if (attack_type not in HASH_ATTACK_TYPES and block_bits
                and row.get("data_log2") is not None and row["data_log2"] > block_bits):
            add(row, "data_over_codebook", f"data={row['data_log2']} > block={block_bits}")
    kinds = Counter(item["kind"] for item in issues)
    return {
        "checked": len(rows),
        "issues": issues,
        "by_kind": dict(kinds),
        "variant_matched": sum(
            1 for row in rows if (row["cipher_slug"], row.get("variant")) in variants
        ),
    }


def build(conn: sqlite3.Connection) -> Dict[str, Any]:
    ciphers = [dict(r) for r in kb.list_ciphers(conn)]
    implemented = _implemented_analysis()
    empirical = _empirical_ciphers()
    planners = _planner_ciphers()
    scopes = _scope_map()
    rows: List[Dict[str, Any]] = []
    for cipher in ciphers:
        slug = str(cipher["slug"])
        methods = implemented.get(slug, [])
        required = required_targets(slug, cipher.get("family"), cipher.get("structure"))
        status = _target_status(methods, required)
        rows.append({
            "cipher": slug,
            "name": cipher.get("name"),
            "family": cipher.get("family"),
            "methods": methods,
            "empirical": slug in empirical,
            "planner": slug in planners,
            "scope": scopes.get(slug, []),
            "targets": status,
            "missing": [k for k, v in status.items() if not v],
        })

    family_cover = Counter()
    target_totals = Counter()
    for row in rows:
        for target, ok in row["targets"].items():
            target_totals[target] += 1
            if ok:
                family_cover[target] += 1

    try:
        from .agent.tools import TOOL_SCHEMAS
        tool_count = len(TOOL_SCHEMAS)
    except Exception:
        tool_count = 0
    try:
        from .contracts import CONTRACTS
        contract_count = len(CONTRACTS)
    except Exception:
        contract_count = 0

    web_templates = len(list((ROOT / "src" / "symagent" / "web" / "templates").glob("*.html")))
    backend_summary = backends.backend_summary()
    structural = [r for r in rows if r["methods"]]
    empirical_only = [r for r in rows if r["empirical"] and not r["methods"]]
    reduced_round = [r for r in structural if "reduced-round" in r.get("scope", [])]
    component = [r for r in structural if "component" in r.get("scope", [])]
    boundary = [r for r in structural if r.get("scope")]
    counts = {
        "ciphers": len(ciphers),
        "analysis_ciphers": len(structural) + len(empirical_only),
        "structural_ciphers": len(structural),
        "reduced_round_ciphers": len(reduced_round),
        "component_ciphers": len(component),
        "boundary_ciphers": len(boundary),
        "unbounded_ciphers": len(structural) - len(boundary),
        "empirical_ciphers": len(empirical_only),
        "planner_ciphers": len([r for r in structural if r.get("planner")]),
        "no_analysis": len(ciphers) - len(structural) - len(empirical_only),
        "templates": query_one(conn, "SELECT COUNT(*) n FROM code_templates")["n"],
        "experiments": query_one(conn, "SELECT COUNT(*) n FROM experiments")["n"],
        "evidence": query_one(conn, "SELECT COUNT(*) n FROM evidence")["n"],
        "plans": query_one(conn, "SELECT COUNT(*) n FROM plans")["n"],
        "agent_sessions": query_one(conn, "SELECT COUNT(*) n FROM agent_sessions")["n"],
        "method_cards": query_one(conn, "SELECT COUNT(*) n FROM method_cards")["n"],
        "tools": tool_count,
        "contracts": contract_count,
        "web_templates": web_templates,
        "backends_total": backend_summary["total"],
        "backends_available": backend_summary["available"],
        "backends_implemented": backend_summary["implemented"],
    }
    return {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "counts": counts,
        "ciphers": rows,
        "family_cover": dict(family_cover),
        "target_totals": dict(target_totals),
        "targets": list(target_totals.keys()),
        "backends": backend_summary["items"],
        "attack_consistency": _attack_consistency(conn),
    }


def to_markdown(report: Dict[str, Any]) -> str:
    c = report["counts"]
    cover = report["family_cover"]
    lines = [
        "# 平台能力与缺口审计",
        "",
        f"> 生成时间：{report['generated_at']}。本报告从 live capability registry 派生，"
        "不是功能宣传；`analysis` 只统计真正能跑的搜索方法（不含 vector/component 校验）。",
        "",
        "## 0. 结论",
        "",
        f"- 算法档案 {c['ciphers']} 个；有可执行分析能力的 **{c['analysis_ciphers']} 个**"
        f"（结构模型 {c['structural_ciphers']}：完整/未标注 {c.get('unbounded_ciphers', 0)} + "
        f"reduced-round {c.get('reduced_round_ciphers', 0)} + component {c.get('component_ciphers', 0)}"
        f"；经验采样 {c['empirical_ciphers']}），完全无分析的 **{c['no_analysis']} 个**。",
        f"- 方法规划层：{c.get('planner_ciphers', 0)} 个算法含 generic method-planner（仅规划，不是特征/证明）。",
        "- 已实现搜索：differential / linear / hull / sample / integral / division-property / "
        "impossible-differential / hash-differential / message-modification；"
        "AES 已加入 3 轮积分区分器与 4 轮 Square 积分密钥恢复（真实 reduced-round 密钥恢复，非 generic planner）；"
        "另有通用 SPN、TWINE/LBlock、AES active-byte、LEA/CHAM/SPARX ARX、"
        "PRESENT/GIFT/RECTANGLE 的 division property 与不可能差分、MD5 单步消息修改。",
        f"- 方法家族覆盖："
        + "、".join(f"{k} {cover.get(k, 0)}/{report.get('target_totals', {}).get(k, c['ciphers'])}" for k in report["targets"]),
        f"- 平台层：{c['tools']} 个 agent 工具、{c['contracts']} 类声明契约、"
        f"{c['backends_available']}/{c['backends_total']} 个外部后端可用、"
        f"{c['web_templates']} 个 Web 页面。",
        "",
        f"**判断：知识库已较完整，求解层已覆盖 {c['structural_ciphers']} 个结构模型，"
        "但真正可运行的密钥恢复目前只有 AES 4 轮 Square 等少数专用模型；"
        "限制平台产出新攻击/新区分器的仍是通用算法 IR、5+ 轮积分/不可能/回旋镖/差分-线性自动搜索、"
        "Hash 模差分和通用自动密钥恢复拼接层。**",
        "",
        "## 1. 算法级能力矩阵",
        "",
        "| 算法 | 家族 | 结构搜索 | 经验采样 | 缺口 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["ciphers"]:
        methods = ", ".join(row["methods"]) or "-"
        empirical = "sample" if row.get("empirical") else "-"
        missing = ", ".join(row["missing"]) or "-"
        lines.append(
            f"| {row['cipher']} | {row['family'] or '-'} | {methods} | {empirical} | {missing} |"
        )
    lines.extend([
        "",
        "## 2. 方法家族覆盖",
        "",
        "| 方法家族 | 有实现的算法数 | 目标算法数 | 缺口 |",
        "| --- | ---: | ---: | --- |",
    ])
    totals = report.get("target_totals", {})
    for target in report["targets"]:
        n = cover.get(target, 0)
        total = totals.get(target, c["ciphers"])
        lines.append(f"| {target} | {n} | {total} | {total - n} |")
    lines.extend([
        "",
        "## 3. 平台层审计",
        "",
        "| 层 | 现有 | 缺口 |",
        "| --- | --- | --- |",
        f"| 数据层 | SQLite + FTS5 + {c['method_cards']} 方法卡 + {c['templates']} 模板 | 向量/语义检索、全文表格抽取 |",
        f"| 求解层 | {c['backends_implemented']} 个已接后端（PySAT/CP-SAT/Z3/MILP）+ AES Square/wide-trail | 通用算法 IR、5+ 轮积分/不可能/回旋镖、ARX 精确模型 |",
        f"| 执行层 | {c['experiments']} 实验、{c['evidence']} 证据、{c['plans']} 计划 | 任务队列、并行实验、失败预算调度 |",
        f"| 智能体层 | {c['tools']} 工具、{c['agent_sessions']} 会话 | 研究主任多角色、树搜索、自动评审/写作 |",
        f"| 评测层 | agent eval / ablation / 安全游戏 | 盲测区分器 benchmark、LLM 新发现 benchmark |",
        f"| 展示层 | {c['web_templates']} 个页面 | 能力矩阵/缺口/队列可视化 |",
        "",
        "## 4. 关键缺口（按对“新攻击/新区分器”的影响排序）",
        "",
        "### P0：没有它就只能做样板",
        "",
        "1. **通用算法 IR / 约束编译器**：`spn.py` 覆盖 RECTANGLE/SKINNY/LED/MIDORI，"
        "`twine_trail.py`/`warp_trail.py`/`lblock_trail.py`/`piccolo_trail.py` 覆盖 GFN/Feistel，"
        "但 AES/ARX/stream/Hash 仍各自为政；"
        "下一步应统一为 `算法描述 -> DDT/LAT/比特置换或 GF(2) 线性层 -> SAT/SMT/MILP/CP`。",
        "2. **积分 / 不可能差分 / 回旋镖 / 差分-线性搜索**：已有 PRESENT/GIFT/RECTANGLE "
        "的 division property 与 impossible 证明器、AES 的 3 轮积分区分器与 4 轮 Square 密钥恢复；"
        "但 5+ 轮积分部分和、AES 8-bit S-box 通用 division property、真实回旋镖/差分-线性搜索仍缺。",
        "3. **密钥恢复层**：已有 `attack-cost` 计算器和 AES 4 轮 Square 端到端密钥恢复（含独立复核与专用 claim contract）；"
        "但还没有通用的“区分器 -> 外围轮 -> 预猜测密钥 -> 密钥排序”自动拼接。",
        "",
        "### P1：决定研究吞吐",
        "",
        "4. **Hash 模差分 / 消息修改**：已有 MD5/SHA-1/SM3 全摘要差分采样，"
        "MD5/SHA-1 单步消息修改，以及 SM3 compression trace；"
        "但完整碰撞路径和 SHA-1/SM3 全轮 message modification 仍未实现。",
        "5. **盲测发现 benchmark**：现有 safety game 能验证攻击，但缺少“隐藏答案、按轮数/数据/时间评分”的 suite。",
        "6. **并行任务队列**：长求解器任务仍同步阻塞；缺少队列、超时预算、失败重试。",
        "",
        "### P2：决定研究质量",
        "",
        "7. **多角色研究主任**：scout/theorist/modeler/experimenter/verifier/critic/writer；"
        "目前 agent 是单循环 + campaign。",
        "8. **全文/表格抽取**：摘要级候选已可用，但 Time/Data/Memory/balanced bits 仍靠人工读表。",
        "9. **证据/契约扩展**：已为 reduced-round 积分密钥恢复增加专门 claim contract（integral-key-recovery，`contracts.py`，共 10 类）；统计区分器和其他专用攻击仍需补充契约。",
        "",
        "## 5. 攻击记录一致性抽查",
        "",
        f"- 检查 {report['attack_consistency']['checked']} 条攻击记录；"
        f"变体名精确匹配 {report['attack_consistency']['variant_matched']} 条；"
        f"发现 **{len(report['attack_consistency']['issues'])}** 条需要人工复核。",
        "- 口径：`time_log2 >= 变体密钥位数` 视为没有密钥搜索收益；"
        "`data_log2 > 分组位数` 视为超过全码本；轮数/概率只做区间检查。",
        "",
    ])
    issues = report["attack_consistency"]["issues"]
    if issues:
        lines.extend([
            "| 记录 | 算法/变体 | 类型 | 问题 | 详情 |",
            "| ---: | --- | --- | --- | --- |",
        ])
        for item in issues[:20]:
            lines.append(
                f"| {item['id']} | {item['cipher']}/{item['variant'] or '-'} | "
                f"{item['attack_type']} | {item['kind']} | {item['detail']} |"
            )
        if len(issues) > 20:
            lines.append(f"| ... | 另有 {len(issues) - 20} 条 | | | |")
    else:
        lines.append("本轮未发现算术不一致；`--attack` 可把任一记录转成成本估算。")
    lines.extend([
        "",
        "## 6. 建议的下一步",
        "",
        "1. 把 AES 4 轮 Square 攻击扩展为 5–6 轮积分部分和/密钥猜测顺序规划（先做成本模型与边界）；",
        "2. 做一个通用 SPN/ARX IR 并接 CP-SAT；把 AES 8-bit S-box 的 division property / monomial prediction 纳入积分搜索；",
        "3. 把 `zero`/`mpt` 作为外部进程接成 integral/impossible 后端；",
        "4. 用 `attack-cost` + `distinguisher-eval` 把已有 trail 升级为 attack candidate；",
        "5. 补盲测 discovery benchmark、多角色 campaign 与更多专用 claim contract。",
        "",
    ])
    return "\n".join(lines)
