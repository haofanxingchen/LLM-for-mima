"""Unattended End-to-End Autonomous Cryptanalysis Pipeline (Wave-23).

Orchestrates the entire zero-touch research lifecycle in one call:
  1. Zero-config KB check/bootstrap (`kb.ensure_kb_initialized`);
  2. Auto-select Top-N highest-value unexplored topics (`prior_art.recommend_research_topics`)
     or accept explicit user topics;
  3. Register every active topic into the deduplicated anti-scoop `watchlist`;
  4. Launch the AI Chief Research Director (`director.run_autonomous_research`) in parallel
     DAG wave mode (Phase 0 prior-art gate -> dynamic researcher team -> Clean-Room verifier);
  5. Export for every topic:
       - full reproducible artifact ZIP (`bundle.zip`, including `reproduce.py` & SHA-256 manifest);
       - Overleaf-ready LaTeX manuscript ZIP (`overleaf_<style>.zip`, `main.tex` + `references.bib`);
  6. Emit an executive `SUMMARY.md` dashboard linking all runs and artifacts.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import director, kb, paper_drafter, prior_art, watchlist
from .config import ROOT
from .db import utcnow


def run_autopipeline(
    conn: sqlite3.Connection,
    *,
    topics: Optional[Sequence[str]] = None,
    top_n: int = 2,
    family: Optional[str] = None,
    mode: str = "auto",
    online_prior_art: bool = False,
    parallel: bool = True,
    max_researchers: int = 5,
    paper_style: str = "zh_thesis",
    register_watchlist: bool = True,
    out_dir: Optional[Path] = None,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Execute a complete unattended multi-topic autonomous research batch."""
    t0 = time.perf_counter()
    kb.ensure_kb_initialized(conn, verbose=False)

    def _emit(ev: Dict[str, Any]) -> None:
        if on_event is not None:
            try:
                on_event(ev)
            except Exception:
                pass

    chosen_topics: List[Dict[str, Any]] = []
    explicit = [str(t).strip() for t in (topics or []) if str(t).strip()]
    if explicit:
        for t in explicit:
            chosen_topics.append({"topic": t, "source": "user_explicit", "opportunity_score": None})
    else:
        lim = max(1, min(6, int(top_n or 2)))
        recs = prior_art.recommend_research_topics(conn, family=family, limit=lim).get("recommendations") or []
        for rec in recs[:lim]:
            chosen_topics.append({
                "topic": rec["suggested_topic"],
                "source": "ai_recommender",
                "cipher_slug": rec.get("cipher_slug"),
                "recommended_method": rec.get("recommended_method"),
                "opportunity_score": rec.get("opportunity_score"),
            })

    if not chosen_topics:
        return {"ok": False, "error": "no topics available to run"}

    target_dir = Path(out_dir) if out_dir is not None else (ROOT / "data" / "autopipeline")
    target_dir.mkdir(parents=True, exist_ok=True)

    _emit({"type": "autopipeline_started", "count": len(chosen_topics), "out_dir": str(target_dir)})

    results: List[Dict[str, Any]] = []
    for idx, item in enumerate(chosen_topics, start=1):
        topic = item["topic"]
        watch_rec = None
        if register_watchlist:
            watch_rec = watchlist.add_watch(
                conn,
                topic,
                cipher=item.get("cipher_slug"),
                method=item.get("recommended_method"),
            )

        _emit({"type": "autopipeline_topic_started", "index": idx, "total": len(chosen_topics), "topic": topic})
        run = director.run_autonomous_research(
            conn,
            topic,
            mode=mode,
            online_prior_art=online_prior_art,
            max_researchers=max_researchers,
            parallel=parallel,
            workspace=target_dir / f"ws_{idx}",
        )

        rid = run["id"]
        slug = run["slug"]
        topic_dir = target_dir / f"{idx:02d}_{slug}"
        topic_dir.mkdir(parents=True, exist_ok=True)

        bundle_bytes, bundle_meta = director.export_director_bundle_zip(conn, rid)
        bundle_path = topic_dir / f"director_{rid}_bundle.zip"
        bundle_path.write_bytes(bundle_bytes)

        ol_bytes, ol_meta = paper_drafter.build_overleaf_zip(conn, rid, style=paper_style)
        ol_path = topic_dir / f"director_{rid}_overleaf_{paper_style}.zip"
        ol_path.write_bytes(ol_bytes)

        (topic_dir / "report.md").write_text(str(run.get("final_report_md") or ""), encoding="utf-8")

        pa = run.get("prior_art_gate") or {}
        entry = {
            "index": idx,
            "topic": topic,
            "source": item.get("source"),
            "opportunity_score": item.get("opportunity_score"),
            "watch_id": watch_rec.get("id") if watch_rec else None,
            "director_run_id": rid,
            "director_slug": slug,
            "status": run.get("status"),
            "verified": bool(run.get("verified")),
            "prior_art_verdict": pa.get("verdict"),
            "prior_art_score": pa.get("overall_score"),
            "researcher_count": len(run.get("roster") or []),
            "parallel_waves_run": run.get("parallel_waves_run", 0),
            "diagrams_count": len(run.get("diagrams") or []),
            "citations_count": ol_meta.get("citations_count", 0),
            "bundle_zip": str(bundle_path),
            "overleaf_zip": str(ol_path),
            "bundle_sha256": bundle_meta["sha256"],
            "overleaf_sha256": ol_meta["sha256"],
            "elapsed_seconds": run.get("elapsed_seconds"),
        }
        results.append(entry)
        _emit({"type": "autopipeline_topic_completed", **entry})

    # Write master SUMMARY.md dashboard
    md_lines = [
        "# 🚀 SymAgent 全自动无人值守科研流水线汇总报告（AutoPipeline Summary）",
        "",
        f"- **生成时间**：`{utcnow()}` · **模式**：`{mode}` · **论文模板**：`{paper_style}` · **总课题数**：**{len(results)}** · **总耗时**：`{round(time.perf_counter() - t0, 3)}s`",
        "",
        "| # | 课题 | 查重结论 (分) | 团队人数 | 状态 | 传播图 | 核验引文 | 交付 ZIP | Overleaf 论文包 |",
        "| ---: | --- | :---: | ---: | :---: | ---: | ---: | --- | --- |",
    ]
    for r in results:
        md_lines.append(
            f"| {r['index']} | {r['topic'][:46]} | `{r['prior_art_verdict']}` ({r['prior_art_score']}) | "
            f"{r['researcher_count']} | `{r['status']}` | {r['diagrams_count']} | {r['citations_count']} | "
            f"`{Path(r['bundle_zip']).name}` | `{Path(r['overleaf_zip']).name}` |"
        )
    md_lines += [
        "",
        "> 每个课题目录下均附带可离线运行的 `reproduce.py`（在 `bundle.zip` 与 `overleaf_*.zip` 中）以及带 SHA-256 校验清单的 `MANIFEST.md`。",
    ]
    summary_md = "\n".join(md_lines) + "\n"
    summary_path = target_dir / "SUMMARY.md"
    summary_path.write_text(summary_md, encoding="utf-8")

    out = {
        "ok": True,
        "generated_at": utcnow(),
        "out_dir": str(target_dir),
        "summary_path": str(summary_path),
        "summary_md": summary_md,
        "topics_count": len(results),
        "completed_count": sum(1 for r in results if r["status"] == "completed"),
        "paper_style": paper_style,
        "items": results,
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
    }
    _emit({"type": "autopipeline_completed", "topics_count": len(results), "elapsed_seconds": out["elapsed_seconds"]})
    return out
