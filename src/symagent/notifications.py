"""Global Live Notification / Background Job Aggregator & KB/Research Gap Hunter (Wave-32).

Powers:
  - Header live alert bell (`GET /api/notifications`) surfacing running Director/Web jobs,
    anti-scoop Watchlist alerts, high-relevance Inbox drafts, and active Research Projects;
  - Unified KB & Research Gap Hunter (`GET /api/gaps`, `/db-audit`, Agent tool, MCP tool)
    combining scorecard health gaps, thin-coverage modern ciphers, unexplored attack angles,
    and explorer disk cache status with 1-click actionable URLs.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List
from urllib.parse import quote

from . import director, inbox_curator, prior_art, projects, scorecard, watchlist
from .db import query, utcnow


def get_live_notifications(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Collect real-time platform alerts, active jobs, inbox recommendations, and project nudges."""
    alerts: List[Dict[str, Any]] = []

    # 1. Running AI Director runs
    try:
        director.ensure_table(conn)
        running_dirs = query(
            conn,
            "SELECT id, topic, status, created_at FROM director_runs WHERE status IN ('running','queued') ORDER BY id DESC LIMIT 5",
        )
        for r in running_dirs:
            alerts.append({
                "kind": "job",
                "tone": "info",
                "icon": "⏳",
                "title": f"AI 科研团队运行中 #{r['id']}",
                "detail": str(r["topic"] or "")[:72],
                "url": "/director",
                "ts": r["created_at"],
            })
    except Exception:
        pass

    # 2. Anti-scoop Watchlist alerts
    try:
        w_items = watchlist.list_watches(conn, active_only=True)
        for w in w_items:
            hits = int(w.get("new_hits_count") or 0)
            if hits > 0:
                alerts.append({
                    "kind": "watchlist",
                    "tone": "warn",
                    "icon": "🚨",
                    "title": f"防撞车预警：{w.get('topic') or w.get('cipher_slug')}",
                    "detail": f"最近巡检发现 {hits} 篇新近在线论文，点击核查撞车风险",
                    "url": "/research-gate#watchlist-section",
                    "ts": w.get("last_checked_at") or w.get("created_at"),
                })
    except Exception:
        pass

    # 3. High-relevance Inbox literature drafts waiting for 1-click curation
    try:
        tri = inbox_curator.triage_inbox_drafts(conn, limit=30)
        rec_n = int((tri.get("counts") or {}).get("RECOMMEND_APPROVE") or 0)
        dup_n = int((tri.get("counts") or {}).get("DUPLICATE_IN_KB") or 0) + int(
            (tri.get("counts") or {}).get("LIKELY_OFFTOPIC") or 0
        )
        if rec_n > 0:
            alerts.append({
                "kind": "inbox",
                "tone": "good",
                "icon": "📥",
                "title": f"文献草稿箱有 {rec_n} 篇高相关推荐论文",
                "detail": f"另检测到 {dup_n} 篇重复/偏题噪声可一键批量清理",
                "url": "/research-gate#inbox-section",
                "ts": utcnow(),
            })
    except Exception:
        pass

    # 4. In-progress Research Projects
    try:
        projs = projects.list_projects(conn, status="active", limit=5)
        for p in projs:
            pct = float((p.get("readiness") or {}).get("readiness_pct") or 0.0)
            if pct < 100.0:
                alerts.append({
                    "kind": "project",
                    "tone": "info",
                    "icon": "📁",
                    "title": f"课题《{str(p['title'])[:32]}》就绪度 {pct:.0f}%",
                    "detail": str((p.get("readiness") or {}).get("next_action") or ""),
                    "url": f"/projects/{p['id']}",
                    "ts": p.get("updated_at"),
                })
    except Exception:
        pass

    return {
        "ok": True,
        "generated_at": utcnow(),
        "count": len(alerts),
        "unread_high_priority": sum(1 for a in alerts if a["tone"] in ("warn", "good")),
        "alerts": alerts[:15],
    }


def hunt_kb_and_research_gaps(conn: sqlite3.Connection, *, limit: int = 10) -> Dict[str, Any]:
    """Identify the highest-leverage KB enrichment targets and open symmetric cryptanalysis research gaps."""
    lim = max(3, min(30, int(limit or 10)))
    sc = scorecard.build(conn)
    kb_parts = (sc.get("scores") or {}).get("kb_parts") or {}

    # 1. Thin-coverage modern ciphers (year >= 2020 with <= 1 verified attack)
    thin_modern = [
        dict(r)
        for r in query(
            conn,
            "SELECT c.slug, c.name, c.family, c.year, c.rounds, COUNT(a.id) AS attack_count "
            "FROM ciphers c LEFT JOIN attacks a ON a.cipher_slug=c.slug "
            "WHERE COALESCE(c.year, 0) >= 2020 "
            "GROUP BY c.slug HAVING attack_count <= 1 "
            "ORDER BY c.year DESC, c.slug LIMIT ?",
            (lim,),
        )
    ]
    for row in thin_modern:
        goal = f"深入评估 {row['name']} ({row['slug']}) 的最新密码分析前沿与安全边界"
        row["director_url"] = f"/director?goal={quote(goal)}"
        row["lit_review_url"] = f"/lit-review?ciphers={quote(str(row['slug']))}"

    # 2. High-value unexplored research topics from AI Topic Recommender
    topics_pkg = prior_art.recommend_research_topics(conn, limit=lim)
    opportunities = list(topics_pkg.get("recommendations") or [])[:lim]
    for op in opportunities:
        cslug = str(op.get("cipher_slug") or "")
        op["director_url"] = f"/director?goal={quote(str(op.get('suggested_goal') or op.get('topic') or ''))}"
        if cslug:
            op["lit_review_url"] = f"/lit-review?ciphers={quote(cslug)}"

    # 3. Precomputed explorer disk cache status
    from .web import explorer_cache

    expected_caches = [
        "sbox_explorer.json",
        "tweakey_r3.json",
        "tweakey_r4.json",
        "tweakey_r5.json",
        "arx_explorer.json",
        "sbox_connectivity.json",
        "impossible_zc.json",
        "invariant_audit.json",
        "slide_rx_audit.json",
        "key_recovery_lab.json",
        "zk_algebraic_lab.json",
    ]
    present_caches = sum(1 for fn in expected_caches if (explorer_cache.CACHE_DIR / fn).is_file())

    return {
        "ok": True,
        "generated_at": utcnow(),
        "kb_readiness_score": (sc.get("scores") or {}).get("sub_scores", {}).get("kb"),
        "kb_parts": kb_parts,
        "explorer_cache": {
            "present": present_caches,
            "expected": len(expected_caches),
            "all_warm": present_caches == len(expected_caches),
        },
        "thin_modern_ciphers": thin_modern,
        "research_opportunities": opportunities,
        "actionable_summary": [
            f"知识库综合就绪度：{(sc.get('scores') or {}).get('sub_scores', {}).get('kb')}%（标准关联 {kb_parts.get('cipher_has_standard')}%，概率覆盖 {kb_parts.get('probability_coverage')}%）",
            f"2020+ 现代薄弱覆盖算法：{len(thin_modern)} 项仅有 ≤1 条攻击基准，适合立项挖掘或补充文献",
            f"预计算冷启动磁盘缓存：{present_caches}/{len(expected_caches)} 就绪",
        ],
    }
