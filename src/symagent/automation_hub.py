"""Automated Daily Research Briefing & Batch Cipher Compliance Audit Hub (Wave-56).

Provides zero-setup automation for daily research management and engineering compliance:
1. `generate_daily_briefing(conn)`:
   Aggregates live KB health (380 ciphers / 822 KATs / 1,050 papers / 832 attacks),
   5-tier lifecycle breakdown, top high-value `hot` research opportunities with rich
   solver support, deprecated-cipher migration watchlist, anti-scoop watchlist status,
   pending literature inbox drafts, recent AI Director runs, active projects, and
   DeepSeek budget telemetry — producing both structured JSON and Markdown.
2. `run_batch_cipher_audit(conn, ...)`:
   Batch-audits any lifecycle tier (`deprecated`, `hot`, `common`, ...), curated
   portfolio preset, or custom list of cipher slugs/Chinese aliases/standard IDs with
   live KAT execution, single-bit SAC avalanche verification, safety margin, PQ
   readiness, compliance verdict, and automated migration recommendations, plus
   CSV and Markdown exporters.
"""

from __future__ import annotations

import csv
import io
import sqlite3
import time
from typing import Any, Dict, List, Optional, Sequence

from . import (
    director,
    kb,
    kb_dispatch,
    lifecycle as _lifecycle,
    playground,
    portfolio,
    prior_art,
    projects,
    usage,
    watchlist,
)
from .db import jload, query, utcnow


def generate_daily_briefing(
    conn: sqlite3.Connection,
    *,
    top_gaps: int = 6,
    deprecated_sample: int = 8,
) -> Dict[str, Any]:
    """Generate a deterministic, zero-setup daily research & compliance briefing."""
    t0 = time.perf_counter()
    kb_dispatch.ensure_action_index(conn)

    st = kb.stats(conn)
    ciphers_all = kb.list_ciphers(conn)
    lc_buckets = _lifecycle.summarize_lifecycle_counts(ciphers_all)
    lc_map = {b["code"]: b["count"] for b in lc_buckets}
    idx_rows = [dict(r) for r in query(conn, "SELECT * FROM cipher_action_index")]

    pq_ready_count = sum(1 for r in idx_rows if int(r.get("pq_ready") or 0) == 1)
    multi_solver_count = sum(1 for r in idx_rows if int(r.get("solver_count") or 0) >= 5)

    # Top high-value `hot` research opportunities (rich solver support + high/medium margin)
    hot_candidates = [
        r for r in idx_rows
        if r.get("lifecycle_status") == "hot"
    ]
    hot_candidates.sort(
        key=lambda x: (
            -int(x.get("solver_count") or 0),
            -(float(x["safety_margin_pct"]) if x.get("safety_margin_pct") is not None else 50.0),
            str(x.get("cipher_slug")),
        )
    )
    hot_opportunities: List[Dict[str, Any]] = []
    for r in hot_candidates[: max(1, min(int(top_gaps or 6), 15))]:
        sl = str(r["cipher_slug"])
        solvers = jload(r["solvers_json"], [])
        hot_opportunities.append({
            "slug": sl,
            "name": str(r["name"]),
            "family": str(r.get("family") or ""),
            "rounds": r.get("rounds"),
            "best_attack_rounds": r.get("best_attack_rounds"),
            "safety_margin_pct": r.get("safety_margin_pct"),
            "solver_count": len(solvers),
            "solvers": solvers,
            "auto_analyze_url": f"/auto-analyze?cipher={sl}",
            "director_url": f"/director?topic=研究+{sl}+的最新密码分析前沿与可验证区分器&autorun=1",
            "detail_url": f"/ciphers/{sl}",
        })

    # Deprecated cipher migration watchlist (high-visibility legacy standards first)
    priority_dep = [
        "des", "3des", "md5", "sha1", "rc4", "aes-ocb2", "aes-ff3-1",
        "kasumi", "blowfish", "morus", "hmac-sha1", "gimli",
    ]
    dep_rows = [r for r in idx_rows if r.get("lifecycle_status") == "deprecated"]
    dep_rank = {sl: i for i, sl in enumerate(priority_dep)}
    dep_rows.sort(key=lambda x: (dep_rank.get(str(x["cipher_slug"]), 999), str(x["cipher_slug"])))
    deprecated_watchlist: List[Dict[str, Any]] = []
    for r in dep_rows[: max(1, min(int(deprecated_sample or 8), 20))]:
        sl = str(r["cipher_slug"])
        mig = kb_dispatch.recommend_cipher_migration(conn, sl, limit=3)
        recs = mig.get("recommendations") or [] if mig.get("ok") else []
        deprecated_watchlist.append({
            "slug": sl,
            "name": str(r["name"]),
            "family": str(r.get("family") or ""),
            "note": (mig.get("cipher") or {}).get("lifecycle_note", "") if mig.get("ok") else "",
            "recommended_slugs": [x["slug"] for x in recs],
            "recommended_names": [x["name"] for x in recs],
            "compare_url": mig.get("compare_url", f"/compare?c={sl}") if mig.get("ok") else f"/compare?c={sl}",
            "detail_url": f"/ciphers/{sl}",
        })

    watches = watchlist.list_watches(conn, limit=10)
    inbox = prior_art.list_inbox_drafts(limit=50)
    dir_runs = director.list_director_runs(conn, limit=5)
    proj_list = projects.list_projects(conn, limit=5)
    budget_status = usage.check_budget_status(conn)
    usage_sum = usage.summary(conn)

    recommended_actions = [
        {
            "title": f"🤖 一键全自动分析前沿热点：{hot_opportunities[0]['name']}" if hot_opportunities else "🤖 一键全自动分析算法",
            "url": hot_opportunities[0]["auto_analyze_url"] if hot_opportunities else "/auto-analyze",
            "desc": "自动匹配并执行该算法全部适用求解器（CP-SAT / S-box / CipherDAG / 量子模型）",
        },
        {
            "title": f"⛔ 批量审计全部 {lc_map.get('deprecated', 0)} 个废弃算法与迁移方案",
            "url": "/ciphers?status=deprecated",
            "desc": "排查旧系统遗留高危原语并一键生成新旧标准对比表",
        },
        {
            "title": "📊 运行标准组合选型审计（国密 / NIST LWC / 256-bit 后量子）",
            "url": "/portfolio",
            "desc": "一键生成多算法合规性与后量子就绪度矩阵（支持 CSV / LaTeX）",
        },
        {
            "title": "🏛️ 启动 AI 自主科研团队（只提主题，全权统筹）",
            "url": "/director",
            "desc": "自动查重、组建研究员分工并行求解并导出 Overleaf 论文包",
        },
    ]

    briefing: Dict[str, Any] = {
        "ok": True,
        "generated_at": utcnow(),
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
        "kb_health": {
            "ciphers": st.get("ciphers", 0),
            "verified_ciphers": st.get("verified_ciphers", 0),
            "verified_vectors": st.get("verified_vectors", 0),
            "papers": st.get("papers", 0),
            "attacks": st.get("attacks", 0),
            "standards": st.get("standards", 0),
            "method_cards": st.get("method_cards", 0),
            "action_index_count": len(idx_rows),
            "solver_engines": len(kb_dispatch.SOLVER_CATALOG),
            "pq_ready_count": pq_ready_count,
            "multi_solver_count": multi_solver_count,
        },
        "lifecycle_buckets": lc_buckets,
        "lifecycle_counts": lc_map,
        "hot_research_opportunities": hot_opportunities,
        "deprecated_watchlist": deprecated_watchlist,
        "watchlist": {
            "count": len(watches),
            "items": watches[:6],
        },
        "inbox": {
            "pending_count": len(inbox),
            "items": inbox[:6],
        },
        "recent_director_runs": dir_runs,
        "active_projects": proj_list,
        "budget": {
            "status": budget_status,
            "summary": usage_sum,
        },
        "recommended_actions": recommended_actions,
    }
    briefing["markdown"] = _render_briefing_markdown(briefing)
    return briefing


def _render_briefing_markdown(b: Dict[str, Any]) -> str:
    kh = b["kb_health"]
    lc = b["lifecycle_counts"]
    lines = [
        f"# 📰 SymAgent 每日自动科研与安全合规简报（{b['generated_at'][:10]}）",
        "",
        "## 1. 知识库与平台健康全景",
        f"- **算法与验证**：`{kh['verified_ciphers']}/{kh['ciphers']}` 算法全核验 | `{kh['verified_vectors']}` 组官方 KAT | `{kh['action_index_count']}` 条机器可调用索引 | `{kh['solver_engines']}` 项可执行求解能力",
        f"- **学术与标准**：`{kh['papers']}` 篇文献 | `{kh['attacks']}` 条攻击基准 | `{kh['standards']}` 项国际/国密标准 | `{kh['method_cards']}` 张可执行方法卡",
        f"- **5 级使用定位分布**：⭐ 常用 `{lc.get('common', 0)}` · 🔥 热门 `{lc.get('hot', 0)}` · ⛔ 废弃 `{lc.get('deprecated', 0)}` · 🕰️ 遗留 `{lc.get('legacy', 0)}` · 🔬 学术 `{lc.get('academic', 0)}`",
        f"- **后量子 256-bit 就绪算法**：`{kh['pq_ready_count']}` 个 | **多引擎深度支持（≥5 引擎）**：`{kh['multi_solver_count']}` 个",
        "",
        "## 2. 🔥 高价值前沿研究切入点（热门算法 + 多引擎可解）",
        "| 算法 | 家族 | 轮数 / 已知最佳攻击 | 安全裕度 | 可用引擎数 | 一键命令 |",
        "| :--- | :--- | :---: | :---: | :---: | :--- |",
    ]
    for item in b.get("hot_research_opportunities") or []:
        margin = f"{item['safety_margin_pct']}%" if item.get("safety_margin_pct") is not None else "-"
        atk = f"{item.get('best_attack_rounds') or '-'} / {item.get('rounds') or '-'}"
        lines.append(
            f"| **{item['name']}** (`{item['slug']}`) | `{item['family']}` | {atk} | {margin} | {item['solver_count']} | `symagent auto {item['slug']}` |"
        )

    lines.extend([
        "",
        "## 3. ⛔ 废弃算法排查与推荐迁移清单",
        "| 废弃算法 | 家族 | 推荐替代标准 | 一键对比链接 |",
        "| :--- | :--- | :--- | :--- |",
    ])
    for dep in b.get("deprecated_watchlist") or []:
        recs = ", ".join(f"`{s}`" for s in dep.get("recommended_slugs") or []) or "-"
        lines.append(f"| **{dep['name']}** (`{dep['slug']}`) | `{dep['family']}` | {recs} | `{dep['compare_url']}` |")

    wl = b.get("watchlist") or {}
    ib = b.get("inbox") or {}
    runs = b.get("recent_director_runs") or []
    projs = b.get("active_projects") or []
    lines.extend([
        "",
        "## 4. 科研进度与自动化护栏状态",
        f"- **防撞车监控条目**：`{wl.get('count', 0)}` | **文献收件箱待审草稿**：`{ib.get('pending_count', 0)}`",
        f"- **近期 AI 团队统筹运行**：`{len(runs)}` 次 | **活跃科研课题**：`{len(projs)}` 个",
    ])
    return "\n".join(lines)


def run_batch_cipher_audit(
    conn: sqlite3.Connection,
    *,
    status: Optional[str] = None,
    portfolio_id: Optional[str] = None,
    ciphers: Optional[Sequence[str]] = None,
    limit: int = 20,
) -> Dict[str, Any]:
    """Batch-audit a lifecycle tier, curated portfolio, or custom list of slugs/aliases."""
    t0 = time.perf_counter()
    kb_dispatch.ensure_action_index(conn)
    lim = max(1, min(int(limit or 20), 50))

    raw_inputs: List[str] = []
    source_label = ""
    if ciphers:
        raw_inputs = [str(x).strip() for x in ciphers if str(x).strip()]
        source_label = f"自定义清单 ({len(raw_inputs)} 项)"
    elif portfolio_id:
        pid = str(portfolio_id).strip().lower()
        pdef = portfolio.CURATED_PORTFOLIOS.get(pid)
        if not pdef:
            return {
                "ok": False,
                "error": f"未知组合 ID: {portfolio_id}",
                "available_portfolios": sorted(portfolio.CURATED_PORTFOLIOS.keys()),
            }
        raw_inputs = list(pdef["ciphers"])
        source_label = f"预置组合：{pdef['title']} ({pid})"
    elif status:
        st = str(status).strip().lower()
        picked = kb_dispatch.smart_select_ciphers(conn, status=st, limit=lim)
        raw_inputs = [it["slug"] for it in picked.get("items") or []]
        meta = _lifecycle.LIFECYCLE_META.get(st, {})
        source_label = f"定位分组：{meta.get('badge_text', st)} (前 {len(raw_inputs)} 项)"
    else:
        picked = kb_dispatch.smart_select_ciphers(conn, status="deprecated", limit=lim)
        raw_inputs = [it["slug"] for it in picked.get("items") or []]
        source_label = f"默认废弃算法合规排查 (前 {len(raw_inputs)} 项)"

    raw_inputs = raw_inputs[:lim]
    idx_map = kb_dispatch.get_action_index_map(conn)

    items: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    seen: set = set()
    for raw in raw_inputs:
        res = kb_dispatch.resolve_cipher_slug(conn, raw)
        if not res.get("ok"):
            unresolved.append({"query": raw, "error": res.get("error"), "candidates": res.get("candidates", [])})
            continue
        slug = str(res["slug"])
        if slug in seen:
            continue
        seen.add(slug)

        pg = playground.run_cipher_playground(conn, slug, sweep_bits=0)
        av = (pg.get("avalanche") or {}) if pg.get("ok") else {}
        aidx = idx_map.get(slug, {})
        lc_status = str(res["lifecycle_status"])
        lc_meta = _lifecycle.LIFECYCLE_META.get(lc_status, _lifecycle.LIFECYCLE_META["academic"])

        kat_ok = bool(pg.get("ok") and (pg.get("matches_kat") is not False) and (pg.get("roundtrip_ok") is not False))
        sac_pct = av.get("avalanche_pct")
        sac_ok = bool(av.get("avalanche_verdict") == "ideal_sac")

        top_replacement = ""
        compare_url = f"/compare?c={slug}"
        if lc_status in ("deprecated", "legacy"):
            mig = kb_dispatch.recommend_cipher_migration(conn, slug, limit=2)
            if mig.get("ok"):
                recs = mig.get("recommendations") or []
                top_replacement = ", ".join(r["slug"] for r in recs)
                compare_url = str(mig.get("compare_url") or compare_url)

        if lc_status == "deprecated":
            compliance = "fail_deprecated"
            compliance_badge = "⛔ 禁止新部署"
            compliance_css = "bad"
        elif lc_status == "legacy":
            compliance = "warn_legacy"
            compliance_badge = "🕰️ 建议升级"
            compliance_css = "warn"
        elif not kat_ok:
            compliance = "warn_kat"
            compliance_badge = "⚠️ KAT 待核查"
            compliance_css = "warn"
        else:
            compliance = "pass"
            compliance_badge = "✅ 合规通过"
            compliance_css = "good"

        items.append({
            "query": raw,
            "slug": slug,
            "name": str(res["name"]),
            "family": str(res.get("family") or ""),
            "lifecycle_status": lc_status,
            "lifecycle_badge": lc_meta["badge_text"],
            "lifecycle_css": lc_meta["css_class"],
            "key_bits_max": aidx.get("key_bits_max"),
            "safety_margin_pct": aidx.get("safety_margin_pct"),
            "pq_ready": bool(aidx.get("pq_ready")),
            "solver_count": int(aidx.get("solver_count") or 0),
            "kat_ok": kat_ok,
            "avalanche_pct": sac_pct,
            "sac_ok": sac_ok,
            "compliance": compliance,
            "compliance_badge": compliance_badge,
            "compliance_css": compliance_css,
            "recommended_replacement": top_replacement,
            "compare_url": compare_url,
            "auto_analyze_url": f"/auto-analyze?cipher={slug}",
            "detail_url": f"/ciphers/{slug}",
        })

    total = len(items)
    kat_passed = sum(1 for x in items if x["kat_ok"])
    sac_ideal = sum(1 for x in items if x["sac_ok"])
    dep_cnt = sum(1 for x in items if x["lifecycle_status"] == "deprecated")
    leg_cnt = sum(1 for x in items if x["lifecycle_status"] == "legacy")
    pq_cnt = sum(1 for x in items if x["pq_ready"])
    comp_pass = sum(1 for x in items if x["compliance"] == "pass")

    report: Dict[str, Any] = {
        "ok": True,
        "generated_at": utcnow(),
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
        "source_label": source_label,
        "summary": {
            "total": total,
            "unresolved_count": len(unresolved),
            "kat_passed": kat_passed,
            "sac_ideal": sac_ideal,
            "deprecated_count": dep_cnt,
            "legacy_count": leg_cnt,
            "pq_ready_count": pq_cnt,
            "compliance_passed": comp_pass,
            "compliance_pass_rate_pct": round(100.0 * comp_pass / total, 1) if total else 0.0,
        },
        "items": items,
        "unresolved": unresolved,
    }
    report["markdown"] = to_batch_markdown(report)
    return report


def to_batch_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "slug", "name", "family", "lifecycle_status", "compliance",
        "key_bits_max", "safety_margin_pct", "pq_ready", "solver_count",
        "kat_ok", "avalanche_pct", "recommended_replacement",
    ])
    for it in report.get("items") or []:
        writer.writerow([
            it["slug"], it["name"], it["family"], it["lifecycle_status"], it["compliance"],
            it.get("key_bits_max") or "", it.get("safety_margin_pct") if it.get("safety_margin_pct") is not None else "",
            "yes" if it.get("pq_ready") else "no", it.get("solver_count", 0),
            "pass" if it.get("kat_ok") else "fail",
            it.get("avalanche_pct") if it.get("avalanche_pct") is not None else "",
            it.get("recommended_replacement") or "",
        ])
    return buf.getvalue()


def to_batch_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"# 📦 批量密码算法合规与雪崩审计报告（{report['source_label']}）",
        "",
        f"- **审计总数**：`{s['total']}` | **合规通过**：`{s['compliance_passed']}/{s['total']}`（{s['compliance_pass_rate_pct']}%） | **KAT 实测通过**：`{s['kat_passed']}/{s['total']}` | **废弃告警**：`{s['deprecated_count']}` | **256-bit 抗量子**：`{s['pq_ready_count']}`",
        "",
        "| 算法 | 定位 | 合规状态 | KAT | SAC 雪崩 | 密钥 | 安全裕度 | 抗量子 | 推荐迁移 |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for it in report.get("items") or []:
        margin = f"{it['safety_margin_pct']}%" if it.get("safety_margin_pct") is not None else "-"
        av = f"{it['avalanche_pct']}%" if it.get("avalanche_pct") is not None else "-"
        kb_s = f"{it['key_bits_max']}b" if it.get("key_bits_max") else "-"
        kat_s = "✅" if it.get("kat_ok") else "⚠️"
        pq_s = "✅" if it.get("pq_ready") else "-"
        rep_s = it.get("recommended_replacement") or "-"
        lines.append(
            f"| **{it['name']}** (`{it['slug']}`) | {it['lifecycle_badge']} | {it['compliance_badge']} | {kat_s} | {av} | {kb_s} | {margin} | {pq_s} | {rep_s} |"
        )
    return "\n".join(lines)
