from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from . import ablation, async_compute, attack, autonomy, campaign, capabilities, components, contracts, copilot, coverage, db_audit, discovery, distinguisher, evals, evidence, explore, frontier, game, graph, health, kb, kb_extract, kb_report, library, literature, literature_auto, living_memory, memory, novelty, plans, platform_audit, review, roles, scorecard, teacher_audit, team, usage
from . import skills as skills_lib
from .analysis.registry import methods, run_search
from .ciphers import create_cipher, supported
from .config import DB_PATH, ROOT, load_config
from .db import init_db, jload, query, query_one
from .research import context as context_lib
from .research import pipeline


def _conn():
    return init_db()


def cmd_init(args: argparse.Namespace) -> int:
    conn = _conn()
    stats = kb.ingest_all(conn)
    print("知识库导入完成：")
    for k, v in stats.items():
        print(f"  {k}: {v}")
    s = kb.stats(conn)
    print("\n数据库统计：")
    for k, v in s.items():
        print(f"  {k}: {v}")
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    conn = _conn()
    stats = kb.ingest_all(conn)
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    if getattr(args, "prune", False):
        pruned = kb.prune_papers(conn)
        standards = kb.prune_standards(conn)
        print(json.dumps({"prune": pruned, "standards": standards}, ensure_ascii=False, indent=2))
    return 0


def cmd_paper_add(args: argparse.Namespace) -> int:
    tags = [x.strip() for x in (args.tags or "").split(",") if x.strip()]
    try:
        entry = literature.add_paper(
            title=args.title,
            authors=args.authors or "",
            year=args.year,
            venue=args.venue or "",
            url=args.url or "",
            category=args.category or "user",
            subcategory=args.subcategory or "manual",
            abstract=args.abstract or "",
            tags=tags,
            notes=args.notes or "",
            slug=args.slug,
            status=args.status or "user",
        )
    except ValueError as exc:
        print(f"添加失败：{exc}")
        return 2
    print(json.dumps(entry, ensure_ascii=False, indent=2))
    if args.ingest:
        conn = _conn()
        stats = kb.ingest_all(conn)
        print(f"已导入：{stats.get('papers', 0)} 条文献")
    return 0


def cmd_paper_enrich(args: argparse.Namespace) -> int:
    report = literature.enrich_from_crossref(
        limit=args.limit,
        dry_run=not args.apply,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    for err in report.get("errors", []):
        print(f"[warn] {err['slug']}: {err['error']}", file=sys.stderr)
    if args.ingest:
        if not args.apply:
            print("dry-run 不导入；加 --apply 后再 --ingest")
            return 2
        stats = kb.ingest_all(_conn())
        print(f"已导入：{stats.get('papers', 0)} 条文献")
    return 0 if report.get("ok") else 2


def cmd_paper_abstracts(args: argparse.Namespace) -> int:
    report = literature.enrich_from_openalex(
        limit=args.limit,
        dry_run=not args.apply,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    for err in report.get("errors", []):
        print(f"[warn] {err['slug']}: {err['error']}", file=sys.stderr)
    if args.ingest:
        if not args.apply:
            print("dry-run 不导入；加 --apply 后再 --ingest")
            return 2
        stats = kb.ingest_all(_conn())
        print(f"已导入：{stats.get('papers', 0)} 条文献")
    return 0 if report.get("ok") else 2


def cmd_paper_promote(args: argparse.Namespace) -> int:
    try:
        entry = literature.promote_paper(
            args.slug,
            category=args.category,
            subcategory=args.subcategory,
            status=args.status,
        )
    except ValueError as exc:
        print(f"提升失败：{exc}")
        return 2
    print(json.dumps(entry, ensure_ascii=False, indent=2))
    if args.ingest:
        conn = _conn()
        stats = kb.ingest_all(conn)
        print(f"已导入：{stats.get('papers', 0)} 条文献")
    return 0


def cmd_paper_remove(args: argparse.Namespace) -> int:
    try:
        entry = literature.remove_paper(args.slug)
    except ValueError as exc:
        print(f"删除失败：{exc}")
        return 2
    print(json.dumps(entry, ensure_ascii=False, indent=2))
    if args.ingest:
        conn = _conn()
        conn.execute("DELETE FROM papers WHERE slug=?", (entry["slug"],))
        conn.commit()
        stats = kb.ingest_all(conn)
        print(f"已删除并重新导入：{stats.get('papers', 0)} 条文献")
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    queries = args.query or None
    report = literature.auto_update(
        queries=queries,
        limit=args.limit,
        sources=args.source,
        require=args.require,
        dry_run=args.dry_run,
        since=args.since,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    for err in report.get("errors", []):
        print(f"[warn] {err['source']} / {err.get('query', '')}: {err['error']}", file=sys.stderr)
    if args.ingest:
        conn = _conn()
        stats = kb.ingest_all(conn)
        print(f"已导入：{stats.get('papers', 0)} 条文献")
    return 0


def cmd_literature_auto(args: argparse.Namespace) -> int:
    conn = _conn()
    if args.plan:
        plan = literature_auto.gap_plan(
            conn, max_queries=args.max_queries, since=args.since
        )
        if args.out:
            path = Path(args.out)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(literature_auto.plan_markdown(plan), encoding="utf-8")
            print(f"wrote {args.out}")
        print(json.dumps(plan, ensure_ascii=False, indent=2) if args.json
              else literature_auto.plan_markdown(plan))
        return 0
    report = literature_auto.auto_cycle(
        conn,
        queries=args.query or None,
        sources=args.sources,
        limit=args.limit,
        since=args.since,
        max_queries=args.max_queries,
        promote=not args.no_promote,
        promote_existing=args.promote_existing,
        ingest=not args.no_ingest,
        dry_run=args.dry_run,
        out=args.out,
    )
    if args.out:
        print(f"wrote {args.out}")
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json
          else literature_auto.to_markdown(report))
    for err in (report.get("update") or {}).get("errors") or []:
        print(f"[warn] {err.get('source')} / {err.get('query', '')}: {err.get('error')}",
              file=sys.stderr)
    return 0


def cmd_literature_backfill(args: argparse.Namespace) -> int:
    report = literature.backfill(
        start_year=args.start_year,
        end_year=args.end_year,
        queries=args.query or None,
        limit=args.limit,
        require=args.require,
        dry_run=args.dry_run,
        prune=args.prune,
        sources=args.source,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    for err in report.get("errors", []):
        print(f"[warn] {err['source']} / {err.get('query', '')}: {err['error']}", file=sys.stderr)
    if args.ingest:
        conn = _conn()
        stats = kb.ingest_all(conn)
        print(f"已导入：{stats.get('papers', 0)} 条文献")
    return 0


def cmd_coverage(args: argparse.Namespace) -> int:
    report = coverage.paper_coverage(
        _conn(),
        start_year=args.start_year,
        end_year=args.end_year,
        include_benchmark=args.include_benchmark,
        thin_threshold=args.thin_threshold,
    )
    markdown = coverage.to_markdown(report)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown, encoding="utf-8")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif args.markdown:
        print(markdown)
    else:
        scope = "含基准" if args.include_benchmark else "不含基准"
        print(f"文献覆盖 {report['start_year']}–{report['end_year']}（{scope}）")
        print(f"窗口内 {report['recent_papers']} / 全部 {report['total_papers']} 条")
        for row in report["years"]:
            print(f"  {row['year']}: {row['count']:>3} 条（基准 {row['benchmark']:>3}）")
        missing = report["gaps"]["missing_subcategories"]
        print(f"近年缺口子类：{len(missing)}")
        for row in missing:
            print(f"  {row['category']}-{row['subcategory']} {row['label']}（最近 {row['latest_year']}）")
        if args.out:
            print(f"wrote {args.out}")
    return 0


def cmd_search_kb(args: argparse.Namespace) -> int:
    conn = _conn()
    query = " ".join(args.query) if isinstance(args.query, list) else args.query
    result = kb.search(conn, query, args.limit, kind=args.kind)
    total = 0
    for kind, rows in result.items():
        if not rows:
            continue
        print(f"\n## {kind} ({len(rows)})")
        for r in rows:
            total += 1
            title = r.get("title") or r.get("name") or r.get("slug")
            snippet = (r.get("snippet") or "").replace("\n", " ")
            print(f"- [{r.get('slug')}] {title}")
            if snippet:
                print(f"  {snippet[:240]}")
    print(f"\n共 {total} 条")
    return 0


def cmd_inbox(args: argparse.Namespace) -> int:
    from . import inbox_curator, prior_art

    conn = _conn()
    action = str(getattr(args, "action", None) or "list").strip().lower()
    slug = str(getattr(args, "slug", None) or "").strip()
    if action == "triage":
        if getattr(args, "auto_dismiss_noise", False):
            res = inbox_curator.batch_curate_inbox(conn, action="dismiss_noise")
            print(json.dumps(res, ensure_ascii=False, indent=2) if getattr(args, "json", False) else f"🧹 已批量清理 {res['processed_count']} 条重复/噪声草稿（剩余 {res['remaining_drafts']} 条）")
            return 0
        if getattr(args, "auto_approve_recommended", False):
            res = inbox_curator.batch_curate_inbox(conn, action="approve_recommended")
            print(json.dumps(res, ensure_ascii=False, indent=2) if getattr(args, "json", False) else f"✨ 已批量转正入库 {res['processed_count']} 篇推荐论文（剩余 {res['remaining_drafts']} 条）")
            return 0
        tri = inbox_curator.triage_inbox_drafts(conn, limit=int(args.limit))
        if getattr(args, "json", False):
            print(json.dumps(tri, ensure_ascii=False, indent=2))
            return 0
        c = tri["counts"]
        print(
            f"=== 📥 AI 文献草稿箱智能分诊（共 {tri['total']} 篇）===\n"
            f"  推荐转正={c['RECOMMEND_APPROVE']} | 人工复核={c['REVIEW_MANUALLY']} | KB重复={c['DUPLICATE_IN_KB']} | 偏题噪声={c['LIKELY_OFFTOPIC']}"
        )
        for it in tri["items"]:
            print(
                f"  [{it['triage_verdict']:17s} | {it['relevance_score']:3d}分 | {it['inferred_category']}-{it['inferred_subcategory']}] "
                f"{it['slug']} ({it.get('year') or '-'}) — {str(it.get('title') or '')[:64]}"
            )
        return 0
    if action == "approve":
        if not slug:
            print("error: approve requires a draft slug (e.g. symagent inbox approve <slug>)", file=sys.stderr)
            return 2
        res = prior_art.approve_inbox_draft(conn, slug)
        if getattr(args, "json", False):
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif res.get("ok"):
            print(f"✅ 已将草稿 {slug}（{res.get('title')}）转正写入 kb/literature/user.yaml 并入库 SQLite（剩余 {res.get('remaining_drafts')} 条）")
        else:
            print(f"❌ 失败：{res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok") else 1
    if action == "dismiss":
        if not slug:
            print("error: dismiss requires a draft slug (e.g. symagent inbox dismiss <slug>)", file=sys.stderr)
            return 2
        res = prior_art.dismiss_inbox_draft(slug)
        if getattr(args, "json", False):
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif res.get("ok"):
            print(f"🗑 已忽略草稿 {slug}（剩余 {res.get('remaining_drafts')} 条）")
        else:
            print(f"❌ 失败：{res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    drafts = prior_art.list_inbox_drafts(limit=int(args.limit))
    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "count": len(drafts), "items": drafts}, ensure_ascii=False, indent=2))
        return 0
    if not drafts:
        print("inbox 为空。")
        return 0
    for d in drafts:
        print(f"- {d['slug']} ({d.get('year') or '-'} · {d.get('venue') or 'online'}) {d.get('title')}")
        if d.get("url"):
            print(f"  {d['url']}")
    print(f"\n共 {len(drafts)} 条草稿；使用 `symagent inbox approve <slug>` 一键转正入库，或 `symagent inbox dismiss <slug>` 忽略。")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    conn = _conn()
    summary = health.validation_summary(conn)
    areas = set(args.area or [])
    items = [w for w in summary["items"] if not areas or w["area"] in areas]
    errors = [w for w in items if w["level"] == "error"]
    warns = [w for w in items if w["level"] == "warn"]
    if args.json:
        print(json.dumps({
            "ok": not errors,
            "errors": len(errors),
            "warnings": len(warns),
            "areas": sorted(areas) if areas else summary["areas"],
            "items": items,
            "groups": summary["groups"],
        }, ensure_ascii=False, indent=2))
    else:
        print(f"errors: {len(errors)}, warnings: {len(warns)}")
        for w in items[: args.limit]:
            print(f"[{w['level']}] {w['area']}: {w['message']}")
        if len(items) > args.limit:
            print(f"... {len(items) - args.limit} more")
    if errors:
        return 1
    return 1 if args.strict and warns else 0


def cmd_doctor(args: argparse.Namespace) -> int:
    conn = _conn()
    audit = db_audit.audit(conn)
    if args.fix:
        db_audit.apply_safe_fixes(conn, fix_stale=True, fix_fts=True, optimize=True)
        audit = db_audit.audit(conn)
    verification = health.verify_vectors(conn) if args.verify else None
    data = health.report(conn)
    if verification is not None:
        data["verification"] = verification
    cache_check = None
    if getattr(args, "check_cache", False):
        cache_dir = Path(__file__).resolve().parents[2] / "data" / "explorer_cache"
        files = sorted(p.name for p in cache_dir.glob("*.json")) if cache_dir.is_dir() else []
        cache_check = {"dir": str(cache_dir), "ready_count": len(files), "expected_min": 11, "ok": len(files) >= 11, "files": files}
        data["explorer_cache"] = cache_check
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(health.to_markdown(data, audit=audit), encoding="utf-8")
    if args.json:
        payload = {"audit": audit, **data}
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        validation = data["validation"]
        vector_data = data["vectors"]
        vectors = vector_data["counts"]
        print("SymAgent doctor")
        print(f"  DB: integrity={audit['db']['integrity']} "
              f"fts={audit['fts']['actual']}/{audit['fts']['expected']} "
              f"indexes={audit['indexes']['present']}/{audit['indexes']['expected']}")
        print(f"  validate: {validation['errors']} errors, {validation['warnings']} warnings")
        print(f"  ciphers: {vectors['implemented']}/{vectors['ciphers']} implemented; "
              f"{vectors['verified']} verified; "
              f"{vectors['verified_vectors']}/{vectors['vectors']} vectors verified")
        if cache_check is not None:
            print(f"  explorer_cache: {cache_check['ready_count']}/{cache_check['expected_min']} files ({'OK' if cache_check['ok'] else 'STALE'})")
        if verification is not None:
            print(f"  verify: {verification['passed']}/{verification['total']} passed, "
                  f"{verification['failed']} failed, {verification['skipped']} skipped")
        if vector_data["unimplemented"]:
            names = ", ".join(c["slug"] for c in vector_data["unimplemented"][:12])
            suffix = "" if len(vector_data["unimplemented"]) <= 12 else ", ..."
            print(f"  unimplemented: {names}{suffix}")
        for group in validation["groups"]:
            print(f"    {group['area']}: {group['errors']} errors, {group['warnings']} warnings")
        if args.out:
            print(f"  wrote {args.out}")
    if verification is not None and not verification["ok"]:
        return 2
    if not data["ok"]:
        return 2
    return 1 if args.strict and data["validation"]["warnings"] else 0


def cmd_frontier(args: argparse.Namespace) -> int:
    directions = None
    if args.query:
        directions = [(f"custom-{i+1}", q) for i, q in enumerate(args.query)]
    report = frontier.scan(directions=directions, since=args.since, limit=args.limit)
    markdown = frontier.to_markdown(report)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(markdown, encoding="utf-8")
    for direction in report["directions"]:
        print(f"{direction['slug']:<24} {direction['count']:>3} 条")
    if report.get("errors"):
        print(f"errors: {len(report['errors'])}")
    print(f"wrote {out}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_hull(args: argparse.Namespace) -> int:
    cipher = args.cipher.lower()
    if cipher not in ("gift", "present", "simon", "sm4"):
        print("目前 hull 支持 GIFT-64 / PRESENT / SIMON / SM4")
        return 1
    if args.record:
        exp = pipeline.run_hull_experiment(
            _conn(),
            cipher,
            method=args.method,
            rounds=args.rounds,
            max_trails=args.max_trails,
            timeout=args.timeout,
            workers=args.workers,
            same_weight=args.same_weight,
            endpoint_attempts=args.endpoint_attempts,
        )
        print(json.dumps(
            {"id": exp["id"], "slug": exp["slug"], "status": exp["status"],
             "best": exp.get("best_result"), "report_path": exp.get("report_path")},
            ensure_ascii=False,
            indent=2,
        ))
        return 0 if exp.get("status") == "completed" else 2
    if args.method == "linear":
        if cipher == "present":
            from .analysis import present_linear_hull as hull_mod
        elif cipher == "gift":
            from .analysis import gift_linear_hull as hull_mod
        else:
            print("目前线性 hull 只支持 PRESENT / GIFT-64")
            return 1

        if args.endpoint_attempts > 1 and hasattr(hull_mod, "scan_endpoints"):
            result = hull_mod.scan_endpoints(
                args.rounds,
                attempts=args.endpoint_attempts,
                max_trails=args.max_trails,
                timeout=args.timeout,
                workers=args.workers,
            )
        else:
            result = hull_mod.estimate(
                args.rounds,
                max_trails=args.max_trails,
                timeout=args.timeout,
                workers=args.workers,
                same_weight=args.same_weight,
            )
        if not result.get("ok"):
            print(result)
            return 2
        print(
            f"{cipher.upper()} {args.rounds} 轮 linear: best=2^{result['best_correlation_log2']} "
            f"sum_sq=2^{result['log2_sum_squares']} gap={result['gap_sq_vs_best']} "
            f"trails={result['trail_count']}"
        )
        print(f"input={result['input_mask']} output={result['output_mask']}")
        for t in result.get("trails", []):
            print(f"  {t['correlation_log2']}  sign={t['correlation_sign']} active={t['active_sboxes']}")
    else:
        if cipher == "present":
            from .analysis import present_hull

            result = present_hull.estimate(
                args.rounds,
                max_trails=args.max_trails,
                timeout=args.timeout,
                workers=args.workers,
                same_weight=args.same_weight,
            )
        elif cipher == "simon":
            from .analysis import simon_hull

            result = simon_hull.estimate(
                args.rounds,
                max_trails=args.max_trails,
                timeout=args.timeout,
                workers=args.workers,
            )
        elif cipher == "sm4":
            from .analysis import sm4_hull

            result = sm4_hull.estimate(
                args.rounds,
                max_trails=args.max_trails,
                timeout=args.timeout,
                workers=args.workers,
                same_weight=args.same_weight,
            )
        else:
            from .analysis import gift_hull

            result = gift_hull.estimate(
                args.rounds,
                max_trails=args.max_trails,
                timeout=args.timeout,
                workers=args.workers,
                same_weight=args.same_weight,
            )
        if not result.get("ok"):
            print(result)
            return 2
        print(
            f"{cipher.upper()} {args.rounds} 轮: best=2^{result['best_log2']} "
            f"lower_bound=2^{result['log2_lower_bound']} "
            f"gap={result['gap_log2']} trails={result['trail_count']}"
        )
        print(f"input={result['input_diff']} output={result['output_diff']}")
        for t in result.get("trails", []):
            print(f"  {t['probability_log2']}  active={t['active_sboxes']}")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_explore(args: argparse.Namespace) -> int:
    conn = _conn()
    hypotheses = explore.generate(conn, since=args.since, limit=args.limit)
    if args.live:
        explore.live_check(hypotheses, since=args.since, limit=args.live_limit)
        hypotheses.sort(key=lambda h: h["score"], reverse=True)
    ran = 0
    if args.run_pilot:
        for h in hypotheses:
            if ran >= args.run_pilot or not h.get("pilot"):
                continue
            p = h["pilot"]
            if p.get("kind") == "hull":
                from .analysis import gift_hull

                hull = gift_hull.estimate(
                    p["rounds"],
                    max_trails=p.get("max_trails", 3),
                    timeout=p.get("timeout", 60.0),
                )
                h["pilot_result"] = {
                    "kind": "hull",
                    "status": "completed" if hull.get("ok") else "error",
                    "best": {
                        "rounds": hull.get("rounds"),
                        "probability_log2": hull.get("best_log2"),
                        "lower_bound_log2": hull.get("log2_lower_bound"),
                        "gap_log2": hull.get("gap_log2"),
                    },
                    "trail_count": hull.get("trail_count"),
                }
                ran += 1
                print(
                    f"pilot: {h['title']} -> hull {hull.get('rounds')} 轮 "
                    f"best=2^{hull.get('best_log2')} lower=2^{hull.get('log2_lower_bound')}"
                )
                continue
            exp = pipeline.run_experiment(
                conn,
                p["cipher"],
                method=p["method"],
                max_rounds=p["max_rounds"],
                engine=p["engine"],
                timeout=args.pilot_timeout,
            )
            h["pilot_result"] = {
                "experiment": exp["slug"],
                "status": exp["status"],
                "best": exp.get("best_result") or {},
                "report_path": exp.get("report_path"),
            }
            ran += 1
            print(
                f"pilot: {h['title']} -> {exp['slug']} "
                f"best_round={(exp.get('best_result') or {}).get('rounds')}"
            )
    markdown = explore.to_markdown(hypotheses, since=args.since, live=args.live)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(markdown, encoding="utf-8")
    for h in hypotheses:
        print(
            f"{h['score']:>5}  {h['title']:<55} "
            f"gap={'Y' if h['kb_gap'] else 'N'} "
            f"risk={h.get('novelty_risk', '-')}"
        )
    print(f"wrote {out}")
    if args.json:
        safe = []
        for h in hypotheses:
            item = {k: v for k, v in h.items() if k not in ("idea", "target")}
            item["idea"] = h["idea"].slug
            item["target"] = h["target"].slug
            safe.append(item)
        print(json.dumps(safe, ensure_ascii=False, indent=2))
    return 0


def cmd_gpu(args: argparse.Namespace) -> int:
    try:
        import torch
    except Exception as exc:
        print(f"torch unavailable: {exc}")
        return 2
    info = {
        "torch": torch.__version__,
        "cuda_available": torch.cuda.is_available(),
        "device_count": torch.cuda.device_count(),
    }
    if torch.cuda.is_available():
        info["devices"] = [torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())]
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def cmd_sample(args: argparse.Namespace) -> int:
    if args.cipher.lower() != "gift":
        print("sample 目前只支持 GIFT-64")
        return 1
    if args.record:
        exp = pipeline.run_sample_experiment(
            _conn(),
            rounds=args.rounds,
            input_diff=args.input_diff,
            output_diff=args.output_diff,
            samples=args.samples,
            batch_size=args.batch_size,
            device=args.device,
            seed=args.seed,
        )
        print(json.dumps(
            {"id": exp["id"], "slug": exp["slug"], "status": exp["status"],
             "best": exp.get("best_result"), "report_path": exp.get("report_path")},
            ensure_ascii=False, indent=2,
        ))
        return 0 if exp.get("status") == "completed" else 2
    from .analysis import gpu_gift

    result = gpu_gift.estimate(
        args.rounds,
        int(args.input_diff, 16),
        int(args.output_diff, 16),
        samples=args.samples,
        batch_size=args.batch_size,
        device=args.device,
        seed=args.seed,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_distinguisher_eval(args: argparse.Namespace) -> int:
    method = args.method.lower()
    try:
        if args.record:
            exp = pipeline.run_distinguisher_experiment(
                _conn(), args.cipher, method=method, rounds=args.rounds,
                input_diff=args.input_diff, output_diff=args.output_diff,
                input_mask=args.input_mask, output_mask=args.output_mask,
                variant=args.variant, samples=args.samples, seed=args.seed,
                key_hex=args.key,
            )
            result = exp["best_result"]
            if args.json:
                print(json.dumps({"experiment": exp, "result": result}, ensure_ascii=False, indent=2))
            else:
                print(f"recorded experiment {exp['slug']} -> {exp['report_path']}")
                print(distinguisher.to_markdown(result))
            return 0 if result.get("ok") else 2
        if method == "differential":
            result = distinguisher.evaluate_differential(
                args.cipher,
                input_diff=args.input_diff,
                output_diff=args.output_diff,
                variant=args.variant,
                rounds=args.rounds,
                samples=args.samples,
                seed=args.seed,
                key_hex=args.key,
            )
        elif method == "linear":
            result = distinguisher.evaluate_linear(
                args.cipher,
                input_mask=args.input_mask,
                output_mask=args.output_mask,
                variant=args.variant,
                rounds=args.rounds,
                samples=args.samples,
                seed=args.seed,
                key_hex=args.key,
            )
        else:
            print("method must be differential or linear")
            return 1
    except Exception as exc:
        print(f"distinguisher evaluation failed: {exc}")
        return 2
    markdown = distinguisher.to_markdown(result)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(markdown)
    return 0 if result.get("ok") else 2


def cmd_discover(args: argparse.Namespace) -> int:
    try:
        result = discovery.run(
            _conn(), args.cipher, method=args.method,
            max_rounds=args.max_rounds, samples=args.samples,
            timeout=args.timeout, seed=args.seed, variant=args.variant,
        )
    except Exception as exc:
        print(f"discovery failed: {exc}")
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result.get("verdict") == "distinguisher_confirmed":
        return 0
    return 0 if result.get("ok") else 2


def cmd_loop(args: argparse.Namespace) -> int:
    report = autonomy.run_loop(
        since=args.since,
        limit=args.limit,
        run_pilots=args.run_pilots,
        allow_proxy=args.allow_proxy,
        rerun=args.rerun,
        timeout=args.timeout,
        fallback=not args.no_fallback,
        hybrid=args.hybrid,
        run_approved=args.run_approved,
        literature=args.literature,
        literature_sources=args.literature_sources,
        literature_max_queries=args.literature_max_queries,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_plans(args: argparse.Namespace) -> int:
    conn = _conn()
    rows = plans.list_plans(conn, status=args.status, limit=args.limit)
    for p in rows:
        print(f"#{p['id']:>3} {p['slug']:<48} {p['status']:<10} {p['title']}")
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


def cmd_plan_add(args: argparse.Namespace) -> int:
    conn = _conn()
    raw = args.spec
    if args.spec_file:
        raw = Path(args.spec_file).read_text(encoding="utf-8")
    if not raw:
        print("需要 --spec 或 --spec-file")
        return 2
    try:
        spec = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"spec must be valid JSON: {exc}")
        return 2
    try:
        row = plans.create_plan(conn, args.title, spec, source="human", notes=args.notes,
                                validate=not args.no_validate)
    except ValueError as exc:
        print(f"invalid plan spec: {exc}")
        return 2
    print(json.dumps(row, ensure_ascii=False, indent=2))
    return 0


def cmd_plan_show(args: argparse.Namespace) -> int:
    conn = _conn()
    plan = plans.get_plan(conn, args.ident)
    if not plan:
        print(f"plan not found: {args.ident}")
        return 1
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    return 0


def cmd_plan_run(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = plans.run_plan(conn, args.ident, timeout=args.timeout,
                                force=args.force, max_seconds=args.max_seconds)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_plan_approve(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = plans.approve_plan(conn, args.ident)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_plan_reject(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = plans.reject_plan(conn, args.ident, args.reason)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_plan_run_approved(args: argparse.Namespace) -> int:
    conn = _conn()
    result = plans.run_approved(conn, limit=args.limit, timeout=args.timeout)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_plan_fill(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = plans.fill_plan(
            conn,
            args.ident,
            run=args.run,
            timeout=args.timeout,
            attempts=args.attempts,
            max_seconds=args.max_seconds,
            max_total_tokens=args.max_tokens,
            force=args.force,
        )
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_plan_scaffold(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = plans.scaffold_plan(conn, args.ident)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_evidence(args: argparse.Namespace) -> int:
    conn = _conn()
    rows = evidence.list_evidence(conn, experiment_id=args.experiment, plan_id=args.plan, limit=args.limit)
    print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


def cmd_evidence_verify(args: argparse.Namespace) -> int:
    conn = _conn()
    if args.all:
        data = evidence.verify_all_evidence(conn, limit=args.limit)
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data["ok"] else 2
    if args.ident is None:
        print("需要证据 id，或使用 --all")
        return 2
    data = evidence.verify_evidence(conn, args.ident)
    if data is None:
        print(f"evidence not found: {args.ident}")
        return 1
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0 if data["status"] == "ok" else 2


def cmd_experiment_replay(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        exp = pipeline.replay_experiment(conn, args.ident)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(
        {"ok": exp.get("status") == "completed", "id": exp["id"], "slug": exp["slug"],
         "status": exp.get("status"), "best": exp.get("best_result"),
         "report_path": exp.get("report_path")},
        ensure_ascii=False,
        indent=2,
    ))
    return 0 if exp.get("status") == "completed" else 2


def cmd_usage(args: argparse.Namespace) -> int:
    conn = _conn()
    data = usage.summary(conn, since=args.since)
    print(json.dumps(data, ensure_ascii=False, indent=2))
    if args.recent:
        print(json.dumps(usage.list_usage(conn, args.recent), ensure_ascii=False, indent=2))
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    conn = _conn()
    print(json.dumps(kb.stats(conn), ensure_ascii=False, indent=2))
    return 0


def _log2(value: Any) -> str:
    return f"2^{value}" if value is not None else "-"


def cmd_ciphers(args: argparse.Namespace) -> int:
    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    rows = kb.list_ciphers(conn, lifecycle_status=getattr(args, "status", None))
    fam = getattr(args, "family", None)
    if fam:
        fl = str(fam).strip().lower()
        rows = [r for r in rows if str(r.get("family") or "").lower() == fl]
    if getattr(args, "json", False):
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    print(f"{'slug':18} {'status':8} {'name':20} {'family':10} {'block':>6} {'key':>6} {'rounds':>7}")
    print("-" * 86)
    for r in rows:
        badge = r.get("lifecycle_badge") or "🔬 学术"
        print(
            f"{r['slug']:18} {badge:7} {r['name'][:20]:20} {str(r.get('family') or '-'):10} "
            f"{str(r.get('block_bits') or '-'):>6} {str(r.get('key_bits') or '-'):>6} {str(r.get('rounds') or '-'):>7}"
        )
    return 0


def cmd_cipher(args: argparse.Namespace) -> int:
    conn = _conn()
    record = kb.get_cipher(conn, args.slug.lower())
    if not record:
        print(f"未找到算法：{args.slug}")
        return 1
    print(f"# {record['name']} ({record['slug']})")
    print(f"结构: {record.get('structure')}  分组: {record.get('block_bits')} bit  密钥: {record.get('key_bits')} bit  轮数: {record.get('rounds')}")
    print(f"说明: {record.get('description')}")
    std_rows = kb.standards_for_cipher(conn, record["slug"], record.get("name") or record["slug"])
    if std_rows:
        print("\n对应标准/规范：")
        for s in std_rows:
            print(f"  - {s.get('standard_id') or s['slug']} | {s.get('organization')} {s.get('year') or ''} | {s['title']}")
    if record["variants"]:
        print("\n变体：")
        for v in record["variants"]:
            print(f"  - {v['name']}: block={v['block_bits']}, key={v['key_bits']}, rounds={v['rounds']}")
    if record["test_vectors"]:
        print("\n测试向量：")
        for tv in record["test_vectors"]:
            print(f"  - {tv.get('variant') or ''} key={tv.get('key_hex')} pt={tv.get('plaintext_hex')} ct={tv.get('ciphertext_hex')} verified={tv.get('verified')}")
    if record["attacks"]:
        print("\n基准攻击记录：")
        for a in record["attacks"]:
            print(
                f"  - {a.get('attack_type')} {a.get('variant') or ''}: "
                f"broken={a.get('rounds_broken') or '-'}/{a.get('total_rounds') or '-'} "
                f"time={_log2(a.get('time_log2'))} source={a.get('source_slug') or '-'} "
                f"verified={a.get('verified')}"
            )
    return 0


def cmd_sbox(args: argparse.Namespace) -> int:
    path = ROOT / "data" / "sbox_properties.json"
    if not path.exists():
        print("还没有 S 盒分析结果。先运行：python scripts\\sbox_analysis.py")
        return 1
    data = json.loads(path.read_text(encoding="utf-8"))
    if args.name:
        data = [x for x in data if args.name.lower() in x["name"].lower()]
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    print(f"{'S 盒':28} {'bits':>4} {'DU':>4} {'max|LAT|':>9} {'max bias':>9} {'NL':>4} {'deg':>4}")
    print("-" * 76)
    for x in data:
        print(
            f"{x['name'][:28]:28} {x['bits']:>4} {x['differential_uniformity']:>4} "
            f"{x['max_lat_abs']:>9} {x['max_linear_bias']:>9.4f} {x['nonlinearity']:>4} {x['algebraic_degree']:>4}"
        )
    print(f"\n共 {len(data)} 个 S 盒；完整逆表见 docs/sbox-report.md")
    return 0


def cmd_component_check(args: argparse.Namespace) -> int:
    conn = _conn()
    if args.cipher:
        report = components.check_cipher(conn, args.cipher)
    else:
        report = components.check_all(conn)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(components.to_markdown(report), encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        if "items" in report:
            print(f"ciphers={report['ciphers']} components={report['components']} "
                  f"ok={report['ok']}")
            for item in report["items"]:
                if not item["ok"]:
                    print(f"FAIL {item['cipher']}: {item['components']} components")
        else:
            print(f"{report['cipher']}: components={report['components']} ok={report['ok']}")
            for item in report["results"]:
                print(f"  {item['status']:<12} {item['kind']:<12} {item['name']}")
    return 0 if report.get("ok") else 2


def cmd_standards(args: argparse.Namespace) -> int:
    conn = _conn()
    rows = kb.list_standards(conn, organization=args.org, algorithm=args.algorithm)
    print(f"{'标准号':24} {'机构':14} {'年份':>4} {'状态':14} {'算法':32} 标题")
    print("-" * 140)
    for r in rows:
        algs = ", ".join(r.get("algorithms") or [])
        print(
            f"{str(r.get('standard_id') or r['slug'])[:24]:24} "
            f"{str(r.get('organization') or '-')[:14]:14} "
            f"{str(r.get('year') or '-'):>4} {str(r.get('status') or '-')[:14]:14} "
            f"{algs[:32]:32} {r['title'][:70]}"
        )
    print(f"\n共 {len(rows)} 条标准/规范")
    return 0


def cmd_arx(args: argparse.Namespace) -> int:
    from .analysis import arx

    if args.cipher.lower() != "speck":
        print("目前 arx 命令只支持 SPECK")
        return 1
    result = arx.beam_search_speck(
        args.variant,
        args.rounds,
        beam_width=args.beam,
        candidates=args.candidates,
        seed=args.seed,
    )
    print(f"SPECK {args.variant}  {args.rounds} 轮")
    print(f"概率: 2^({result.probability_log2:.3f})  用时: {result.seconds:.3f}s  heuristic={result.heuristic}")
    print(f"输入差分: {result.input_diff}")
    print(f"输出差分: {result.output_diff}")
    verification = arx.verify_speck_trail(result.trail, result.word_bits)
    print(f"独立复核: {verification}")
    for entry in result.trail:
        print(
            f"  round {entry['round']}: in=({entry['dx_in']},{entry['dy_in']}) "
            f"out=({entry['dx_out']},{entry['dy_out']}) log2p={entry['probability_log2']}"
        )
    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    return 0


def cmd_backends(args: argparse.Namespace) -> int:
    from .analysis.backends import list_backends

    rows = list_backends()
    print(f"{'后端':16} {'类别':18} {'可用':4} {'适配':12} 位置")
    print("-" * 110)
    for b in rows:
        print(f"{b.name:16} {b.category:18} {'Y' if b.available else 'N':4} {b.adapter:12} {b.location[:55]}")
    print(f"\n共 {len(rows)} 个后端；可用 {sum(1 for b in rows if b.available)} 个。")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from .analysis.backends import backend_summary

    conn = _conn()
    s = kb.stats(conn)
    warnings = kb.validate(conn)
    db_report = db_audit.audit(conn)
    experiments = pipeline.list_experiments(conn, 1)
    backends = backend_summary()
    plan_counts = {r["status"]: r["n"] for r in query(
        conn, "SELECT status, COUNT(*) AS n FROM plans GROUP BY status ORDER BY status"
    )}
    evidence_count = query_one(conn, "SELECT COUNT(*) AS n FROM evidence")["n"]
    token_total = query_one(conn, "SELECT COALESCE(SUM(total_tokens),0) AS n FROM llm_usage")["n"]
    stale_running = query_one(
        conn,
        "SELECT COUNT(*) AS n FROM experiments WHERE status='running' "
        "AND started_at IS NOT NULL AND julianday(started_at) < julianday('now','-30 minutes')",
    )["n"]
    import json as _json

    cfg = load_config()
    print(f"SymAgent {cfg['platform']['version']}")
    print(f"root: {ROOT}")
    print(f"db:   {DB_PATH}")
    print("")
    for key in ("ciphers", "standards", "papers", "attacks", "code_templates", "test_vectors", "tasks"):
        print(f"  {key:14} {s.get(key, 0)}")
    print(f"  verified ciphers {s.get('verified_ciphers', 0)}")
    print(f"  verified vectors {s.get('verified_vectors', 0)}")
    print("")
    print(f"backends: {backends['available']}/{backends['total']} available, {backends['implemented']} implemented")
    print(f"validate: {sum(1 for w in warnings if w['level'] == 'error')} errors, {sum(1 for w in warnings if w['level'] == 'warn')} warnings")
    print(
        f"db-audit: integrity={db_report['db']['integrity']} "
        f"fts={db_report['fts']['actual']}/{db_report['fts']['expected']} "
        f"dup_titles={db_report['duplicates']['papers']['title_groups_count']} "
        f"indexes={db_report['indexes']['present']}/{db_report['indexes']['expected']}"
    )
    print(f"plans: {plan_counts or '{}'}; evidence: {evidence_count}; llm_tokens: {token_total}")
    if stale_running:
        print(f"stale running experiments: {stale_running} (run `symagent experiments-repair`)")
    if experiments:
        e = experiments[0]
        best = e.get("best_result") or {}
        best_round = best.get("rounds")
        if best_round is None and best.get("rows"):
            best_round = len(best["rows"])
        print(f"latest experiment: #{e['id']} {e['slug']} status={e['status']} best_round={best_round}")
    else:
        print("latest experiment: none")
    if args.json:
        print(_json.dumps({
            "stats": s,
            "backends": backends,
            "warnings": warnings,
            "plans": plan_counts,
            "evidence": evidence_count,
            "llm_tokens": token_total,
            "stale_running": stale_running,
            "db_audit": db_report,
            "latest_experiment": experiments[0] if experiments else None,
        }, ensure_ascii=False, indent=2))
    return 0


def cmd_db_audit(args: argparse.Namespace) -> int:
    conn = _conn()
    report = db_audit.audit(conn)
    fixed = None
    if args.fix_indexes or args.fix_stale or args.fix_fts or args.optimize or args.vacuum:
        fixed = db_audit.apply_safe_fixes(
            conn,
            fix_stale=args.fix_stale,
            fix_fts=args.fix_fts,
            optimize=args.optimize,
            vacuum=args.vacuum,
        )
        report = db_audit.audit(conn)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(db_audit.to_markdown(report), encoding="utf-8")
    if args.json:
        payload = {"report": report}
        if fixed is not None:
            payload["fixes"] = fixed
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(db_audit.describe(report))
        if fixed is not None:
            print("\nfixes:", json.dumps(fixed, ensure_ascii=False))
    return 0 if report.get("ok") else 2


def cmd_db_backup(args: argparse.Namespace) -> int:
    result = db_audit.backup(_conn(), args.out)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_methods(args: argparse.Namespace) -> int:
    print(json.dumps(methods(), ensure_ascii=False, indent=2))
    return 0


def cmd_method_cards(args: argparse.Namespace) -> int:
    conn = _conn()
    if args.slug:
        record = kb.get_method(conn, args.slug.lower())
        if not record:
            print(f"method card not found: {args.slug}")
            return 1
        print(json.dumps(record, ensure_ascii=False, indent=2))
        return 0
    rows = kb.list_methods(conn, category=args.category, status=args.status)
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    print(f"{'slug':<30} {'cat':<4} {'status':<14} name")
    for row in rows:
        print(f"{row['slug']:<30} {str(row.get('category') or '-'):<4} "
              f"{str(row.get('status') or '-'):<14} {row.get('name')}")
    return 0


def cmd_capabilities(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps({
            "capabilities": capabilities.matrix(),
            "plan_types": capabilities.supported_plan_types(),
        }, ensure_ascii=False, indent=2))
    else:
        print(capabilities.describe())
    return 0


def cmd_graph(args: argparse.Namespace) -> int:
    conn = _conn()
    if args.gaps:
        report = graph.gaps(conn, cipher=args.cipher)
        markdown = graph.gaps_markdown(report)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(markdown, encoding="utf-8")
            print(f"wrote {args.out}")
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            for row in report["items"][: max(1, args.limit)]:
                flags = ", ".join(f["id"] for f in row["flags"])
                print(f"{row['cipher']:12} score={row['score']:>2}  "
                      f"attacks={row['verified_attacks']}/{row['total_attacks']}  "
                      f"best_exp={(row.get('best_experiment') or {}).get('rounds', '-'):>4}  {flags}")
        return 0
    if args.focus:
        result = graph.focus(conn, args.focus, depth=args.depth,
                             max_nodes=args.max_nodes, include_evidence=args.evidence)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif args.mermaid:
            print(graph.to_mermaid(result, max_nodes=args.max_nodes))
        else:
            print(graph.focus_text(result))
        if args.out:
            text = graph.focus_text(result) + "\n\n```mermaid\n" + graph.to_mermaid(result) + "\n```\n"
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"\nwrote {args.out}")
        return 0
    report = graph.build_dict(conn, include_evidence=args.evidence)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(graph.graph_markdown(report), encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        s = report["stats"]
        print(f"nodes={s['nodes']} edges={s['edges']} isolated={s['isolated']} "
              f"avg_degree={s['average_degree']}")
        print("node_types:", json.dumps(s["node_types"], ensure_ascii=False))
        print("edge_types:", json.dumps(s["edge_types"], ensure_ascii=False))
    return 0


def cmd_gaps(args: argparse.Namespace) -> int:
    conn = _conn()
    report = graph.gaps(conn, cipher=args.cipher)
    markdown = graph.gaps_markdown(report)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    print(f"算法数：{report['total']}；缺口分布：{json.dumps(report['summary']['flag_counts'], ensure_ascii=False)}")
    print("")
    print(f"{'算法':12} {'分数':>4} {'核验攻击':>8} {'公开轮':>6} {'平台轮':>6}  主要缺口")
    print("-" * 100)
    for item in report["items"][: args.limit]:
        best_exp = (item.get("best_experiment") or {}).get("rounds", "-")
        flags = ", ".join(f["id"] for f in item["flags"]) or "-"
        print(f"{item['cipher']:12} {item['score']:>4} "
              f"{str(item['verified_attacks']) + '/' + str(item['total_attacks']):>8} "
              f"{str(item.get('best_known_rounds') if item.get('best_known_rounds') is not None else '-'):>6} "
              f"{str(best_exp):>6}  {flags}")
    return 0


def cmd_scorecard(args: argparse.Namespace) -> int:
    conn = _conn()
    report = scorecard.build(conn, include_graph=not args.no_graph)
    markdown = scorecard.to_markdown(report)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(markdown)
    return 0


def cmd_agent_eval(args: argparse.Namespace) -> int:
    reports = []
    if args.suite in ("offline", "all"):
        reports.append(evals.run_offline())
    if args.suite in ("live", "all"):
        if args.limit <= 0:
            print("error: --suite live 需要 --limit > 0", file=sys.stderr)
            return 1
        reports.append(evals.run_live(
            limit=args.limit,
            max_tool_rounds=args.max_tool_rounds,
            max_tokens=args.max_tokens,
            max_seconds=args.max_seconds,
            task_ids=args.task,
        ))
    if args.suite in ("blind", "all"):
        reports.append(evals.run_blind(
            max_tool_rounds=args.max_tool_rounds,
            max_tokens=args.max_tokens,
            max_seconds=args.max_seconds,
        ))
    if not reports:
        print("error: no suite selected", file=sys.stderr)
        return 1
    combined = reports[0] if len(reports) == 1 else {
        "suite": "all",
        "generated_at": reports[0].get("generated_at"),
        "ok": all(r.get("ok") for r in reports),
        "score": round(sum(float(r.get("score") or 0) for r in reports) / len(reports), 2),
        "passed": sum(int(r.get("passed") or 0) for r in reports),
        "total": sum(int(r.get("total") or 0) for r in reports),
        "duration_s": round(sum(float(r.get("duration_s") or 0) for r in reports), 3),
        "suites": reports,
        "tasks": [task for r in reports for task in r.get("tasks", [])],
    }
    paths = evals.write_report(combined, out=args.out, json_out=args.json_out)
    if args.json:
        print(json.dumps(combined, ensure_ascii=False, indent=2))
    else:
        print(evals.to_markdown(combined))
    for label, path in paths.items():
        print(f"wrote {label}: {path}")
    return 0 if combined.get("ok") else 1


def cmd_game_start(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = game.start(
            conn, game_type=args.game, cipher=args.cipher, rounds=args.rounds,
            variant=args.variant, key_bits=args.key_bits,
            threshold_log2=args.threshold, query_budget=args.budget,
            samples=args.samples, trials=args.trials, key_hex=args.key,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(game.to_markdown(result))
        print(f"\nquery: symagent game-query {result['id']} <plaintext_hex>")
        if args.game == "tkr":
            print(f"submit: symagent game-submit-key {result['id']} --key <full_key_hex>")
        elif args.game == "ind-cpa":
            print(f"challenge: symagent game-challenge {result['id']} --m0 ... --m1 ...")
            print(f"guess: symagent game-guess {result['id']} --bit 0/1")
        else:
            print(f"submit: symagent game-submit {result['id']} --input-diff ... --output-diff ...")
    return 0


def cmd_game_query(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = game.query_oracle(conn, args.session, args.plaintext)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_game_submit(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = game.submit(
            conn, args.session, args.input_diff, args.output_diff,
            samples=args.samples, seed=args.seed,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(game.to_markdown(result))
        print(f"\nwon={result['won']} estimate=2^({result['estimate_log2']}) "
              f"ci_low=2^({result['ci_low_log2']})")
    return 0 if result.get("won") else 2


def cmd_game_submit_key(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = game.submit_key(conn, args.session, args.key)
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2) if args.json else game.to_markdown(result))
    return 0 if result.get("won") else 2


def cmd_game_challenge(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = game.challenge(conn, args.session, args.m0, args.m1)
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_game_guess(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = game.guess(conn, args.session, args.bit)
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_game_replay(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = game.replay(conn, args.session, trials=args.trials)
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("wins", 0) == result.get("trials") else 2


def cmd_game_controller(args: argparse.Namespace) -> int:
    from .game_controller import run

    run(port=args.port, host=args.host)
    return 0


def cmd_game_controller_stop(args: argparse.Namespace) -> int:
    print(json.dumps(game.stop_controller(), ensure_ascii=False, indent=2))
    return 0


def cmd_game_list(args: argparse.Namespace) -> int:
    rows = game.list_sessions(_conn(), limit=args.limit, status=args.status)
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    print(f"{'id':>4} {'cipher':8} {'rounds':>6} {'status':8} {'queries':>8} {'threshold':>10} {'estimate':>10}")
    print("-" * 70)
    for row in rows:
        print(f"{row['id']:>4} {row['cipher']:8} {row['rounds']:>6} {row['status']:8} "
              f"{str(row.get('queries_used')) + '/' + str(row.get('query_budget')):>8} "
              f"{str(row.get('threshold_log2')):>10} {str(row.get('estimate_log2') or '-'):>10}")
    return 0


def cmd_game_show(args: argparse.Namespace) -> int:
    row = game.get_session(_conn(), args.session)
    if not row:
        print("error: game session not found", file=sys.stderr)
        return 1
    print(json.dumps(row, ensure_ascii=False, indent=2) if args.json else game.to_markdown(row))
    return 0


def cmd_agent_ablation(args: argparse.Namespace) -> int:
    modes = [m.strip() for m in (args.modes or "").split(",") if m.strip()] or None
    task_ids = [t.strip() for t in (args.tasks or "").split(",") if t.strip()] or None
    report = ablation.run(
        modes=modes,
        repeat=args.repeat,
        task_ids=task_ids,
        max_tool_rounds=args.max_tool_rounds,
        max_tokens=args.max_tokens,
        max_seconds=args.max_seconds,
    )
    markdown = ablation.to_markdown(report)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"wrote {args.json_out}")
    print(markdown if not args.json else json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if all(r["status"] == "pass" for r in report["results"]) else 2


def cmd_context(args: argparse.Namespace) -> int:
    conn = _conn()
    pack = context_lib.build(
        conn,
        cipher=args.cipher,
        method=args.method,
        goal=args.goal,
        budget_chars=args.budget,
    )
    if args.out:
        path = context_lib.write(pack, args.out)
        print(f"wrote {path}")
    if args.json:
        print(json.dumps(pack, ensure_ascii=False, indent=2))
    else:
        print(pack["markdown"])
    return 0


def cmd_memory(args: argparse.Namespace) -> int:
    conn = _conn()
    if args.sync:
        print(json.dumps(memory.sync_experiments(conn), ensure_ascii=False, indent=2))
        print(json.dumps(memory.sync_plans(conn), ensure_ascii=False, indent=2))
    if args.retire:
        print(json.dumps(memory.retire(conn, args.retire, args.reason or ""), ensure_ascii=False, indent=2))
        return 0
    rows = memory.list_memory(conn, cipher=args.cipher, method=args.method,
                              kind=args.kind, limit=args.limit)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(memory.markdown(rows), encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        print(memory.markdown(rows))
    return 0


def cmd_memory_sync(args: argparse.Namespace) -> int:
    conn = _conn()
    result = {
        "experiments": memory.sync_experiments(conn, limit=args.limit),
        "plans": memory.sync_plans(conn, limit=args.limit),
        "stats": memory.stats(conn),
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_contract_check(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = contracts.check_experiment(conn, args.experiment, record=args.record)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(contracts.to_markdown(result), encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(contracts.to_markdown(result))
    return 0 if result.get("ok") else 1


def cmd_kb_extract(args: argparse.Namespace) -> int:
    conn = _conn()
    result = kb_extract.run(
        conn,
        paper=args.paper,
        limit=args.limit,
        query_text=args.query,
        mode=args.engine,
        apply=args.apply,
        out=args.out,
        timeout=args.timeout,
        budget_tokens=args.max_tokens,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result.get("ok"):
        print(result.get("markdown") or "")
        if result.get("candidates"):
            print(json.dumps(result["candidates"], ensure_ascii=False, indent=2))
    else:
        print(f"error: {result.get('error')}", file=sys.stderr)
        return 1
    return 0


def cmd_kb_candidates(args: argparse.Namespace) -> int:
    if args.dedupe:
        conn = _conn()
        result = kb_extract.annotate_duplicates(conn)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.promote or args.reject:
        candidate_id = args.promote or args.reject
        action = "promote" if args.promote else "reject"
        try:
            result = kb_extract.review_candidate(
                candidate_id, action, note=args.reason or ""
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if action == "promote":
            print("已写入 kb/benchmarks/promoted.yaml（verified=false）；请回原文核验后手动改 verified 并 ingest。")
        return 0
    rows = kb_extract.list_candidates(status=args.status)
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("暂无候选。运行 `symagent kb-extract --paper <slug> --apply` 生成。")
        return 0
    print(f"{'id':38} {'算法':12} {'类型':20} {'轮':>5} {'置信':>5} {'状态':10} 出处")
    print("-" * 120)
    for item in rows[: args.limit]:
        rounds = item.get("rounds_broken") or item.get("distinguisher_rounds") or "-"
        print(f"{str(item.get('id'))[:38]:38} {str(item.get('cipher_slug'))[:12]:12} "
              f"{str(item.get('attack_type'))[:20]:20} {str(rounds):>5} "
              f"{str(item.get('confidence')):>5} {str(item.get('review_status')):10} "
              f"{item.get('source_slug')}")
    return 0


def cmd_kb_report(args: argparse.Namespace) -> int:
    conn = _conn()
    report = kb_report.build(conn)
    markdown = kb_report.to_markdown(report)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(markdown)
    return 0


def cmd_attack_cost(args: argparse.Namespace) -> int:
    try:
        if args.experiment:
            result = attack.from_experiment(
                _conn(), str(args.experiment),
                key_bits=args.key_bits, block_bits=args.block_bits,
                guessed_key_bits=args.guessed_key_bits,
                key_recovery_rounds=args.key_recovery_rounds,
                target_pairs=args.target_pairs,
                filter_bits=args.filter_bits,
                partial_cost_log2=args.partial_cost_log2,
                memory_bytes_per_candidate=args.memory_bytes,
            )
        elif args.attack:
            result = attack.from_attack_record(
                _conn(), str(args.attack),
                key_bits=args.key_bits, block_bits=args.block_bits,
                guessed_key_bits=args.guessed_key_bits,
                target_pairs=args.target_pairs,
                filter_bits=args.filter_bits,
                partial_cost_log2=args.partial_cost_log2,
                memory_bytes_per_candidate=args.memory_bytes,
            )
        elif args.method == "linear":
            result = attack.estimate_linear(
                args.cipher, args.correlation_log2,
                key_bits=args.key_bits or 128, block_bits=args.block_bits or 128,
                guessed_key_bits=args.guessed_key_bits,
                distinguisher_rounds=args.distinguisher_rounds,
                key_recovery_rounds=args.key_recovery_rounds,
                target_pairs=args.target_pairs,
                filter_bits=args.filter_bits,
                partial_cost_log2=args.partial_cost_log2,
                memory_bytes_per_candidate=args.memory_bytes,
            )
        else:
            result = attack.estimate_differential(
                args.cipher, args.probability_log2,
                key_bits=args.key_bits or 128, block_bits=args.block_bits or 128,
                guessed_key_bits=args.guessed_key_bits,
                distinguisher_rounds=args.distinguisher_rounds,
                key_recovery_rounds=args.key_recovery_rounds,
                target_pairs=args.target_pairs,
                filter_bits=args.filter_bits,
                partial_cost_log2=args.partial_cost_log2,
                memory_bytes_per_candidate=args.memory_bytes,
            )
    except Exception as exc:
        print(f"attack cost failed: {exc}")
        return 2
    markdown = attack.to_markdown(result)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(markdown)
    return 0


def cmd_platform_gaps(args: argparse.Namespace) -> int:
    report = platform_audit.build(_conn())
    markdown = platform_audit.to_markdown(report)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(markdown)
    return 0


def cmd_teacher_audit(args: argparse.Namespace) -> int:
    conn = _conn()
    report = teacher_audit.build(conn)
    markdown = teacher_audit.to_markdown(report)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(markdown)
    return 0


def cmd_benchmarks(args: argparse.Namespace) -> int:
    conn = _conn()
    sql = (
        "SELECT a.*, c.name AS cipher_name FROM attacks a "
        "LEFT JOIN ciphers c ON c.slug=a.cipher_slug WHERE 1=1"
    )
    params: list[Any] = []
    if args.cipher:
        sql += " AND a.cipher_slug=?"
        params.append(args.cipher.lower())
    if args.type:
        sql += " AND a.attack_type=?"
        params.append(args.type)
    if args.verified:
        sql += " AND a.verified=?"
        params.append(1 if args.verified == "yes" else 0)
    sql += " ORDER BY a.cipher_slug, a.attack_type, COALESCE(a.rounds_broken, a.distinguisher_rounds) DESC LIMIT ?"
    params.append(args.limit)
    rows = query(conn, sql, params)
    print(f"{'密码':12} {'变体':16} {'攻击':24} {'模型':16} {'区分':>5} {'攻破/总':>9} {'Time':>10} {'Data':>10} {'Prob':>10} {'年':>5} {'核验':>4}")
    print("-" * 132)
    for r in rows:
        print(
            f"{r['cipher_slug']:12} {str(r['variant'] or '')[:16]:16} {str(r['attack_type'])[:24]:24} "
            f"{str(r['model'] or '')[:16]:16} {str(r['distinguisher_rounds'] or '-'):>5} "
            f"{(str(r['rounds_broken'] or '-') + '/' + str(r['total_rounds'] or '-')):>9} "
            f"{_log2(r['time_log2']):>10} {_log2(r['data_log2']):>10} {_log2(r['probability_log2']):>10} "
            f"{str(r['year'] or '-'):>5} {'Y' if r['verified'] else 'N':>4}"
        )
    print(f"\n共 {len(rows)} 条（可用 --cipher / --type / --limit 过滤）")
    return 0


def _print_search(result: Dict[str, Any]) -> None:
    secs = result.get("solve_seconds", result.get("seconds"))
    is_linear = result.get("method") == "linear"
    print(f"轮数: {result.get('rounds')}  状态: {result.get('status')}  用时: {secs}s")
    metric = "相关性" if is_linear else "概率"
    value = result.get("correlation_log2") if is_linear else result.get("probability_log2")
    print(f"活跃 S 盒: {result.get('active_sboxes')}  {metric}: {_log2(value)}")
    print(f"输入{'掩码' if is_linear else '差分'}: {result.get('input_diff')}")
    print(f"输出{'掩码' if is_linear else '差分'}: {result.get('output_diff')}")
    if result.get("verification"):
        print(f"独立复核: {result['verification']}")
    if result.get("message"):
        print(f"消息: {result['message']}")
    for entry in result.get("trail", []):
        if "dx_in" in entry:
            print(
                f"  round {entry['round']}: in=({entry.get('dx_in')},{entry.get('dy_in')}) "
                f"out=({entry.get('dx_out')},{entry.get('dy_out')}) log2p={entry.get('probability_log2')}"
            )
            continue
        if "active" in entry and "columns" in entry:
            print(
                f"  round {entry['round']}: active={entry.get('active')} "
                f"sboxes={entry.get('active_sboxes')} columns={entry.get('columns')}"
            )
            continue
        active = entry.get("active_sboxes")
        if active is None:
            active = sum(1 for s in entry.get("sboxes", []) if s.get("din") or s.get("u"))
        source = entry.get("input_mask", entry.get("input_diff"))
        after = entry.get("after_linear", entry.get("after_p", entry.get("after_perm")))
        print(f"  round {entry['round']}: in={source} out={after} active={active}")


def cmd_integral_eval(args: argparse.Namespace) -> int:
    from .analysis import integral_eval

    try:
        bits = integral_eval.parse_bits(args.active_bits)
        result = integral_eval.evaluate(
            args.cipher,
            args.rounds,
            bits,
            keys=args.keys,
            bases=args.bases,
            seed=args.seed,
            max_active_bits=args.max_active_bits,
            timeout=args.timeout,
        ).as_dict()
    except Exception as exc:
        print(f"integral eval failed: {exc}")
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"算法: {result['cipher']}  轮数: {result['rounds']}  "
              f"活跃位: {len(result['active_bits'])}  Data: 2^{result['data_log2']}")
        print(f"状态: {result['status']}  trials={result['trials']}  "
              f"用时: {result['solve_seconds']}s")
        print(f"平衡位: {result['balanced_bits_count']}  mask={result['balanced_mask']}")
        print(f"位列表: {result['balanced_bits']}")
        if result.get("message"):
            print(f"说明: {result['message']}")
    return 0


def cmd_dl_search(args: argparse.Namespace) -> int:
    from .analysis import differential_linear

    try:
        result = differential_linear.plan_for(
            args.cipher, args.differential_rounds, args.linear_rounds,
            timeout=args.timeout, workers=args.workers, objective=args.objective,
        )
    except Exception as exc:
        print(f"differential-linear search failed: {exc}")
        return 2
    markdown = differential_linear.to_markdown(result)
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2) if args.json else markdown)
    return 0


def cmd_boomerang_search(args: argparse.Namespace) -> int:
    from .analysis import boomerang

    try:
        result = boomerang.plan_for(
            args.cipher, args.upper_rounds, args.lower_rounds,
            timeout=args.timeout, workers=args.workers, objective=args.objective,
        )
    except Exception as exc:
        print(f"boomerang search failed: {exc}")
        return 2
    markdown = boomerang.to_markdown(result)
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2) if args.json else markdown)
    return 0


def cmd_key_recovery_plan(args: argparse.Namespace) -> int:
    from .analysis import key_recovery

    try:
        plan = key_recovery.plan_from_search(
            args.cipher,
            args.rounds,
            key_bits=args.key_bits,
            recovery_rounds=args.recovery_rounds,
            objective=args.objective,
            timeout=args.timeout,
            workers=args.workers,
            target_pairs=args.target_pairs,
        )
    except Exception as exc:
        print(f"key recovery plan failed: {exc}")
        return 2
    markdown = key_recovery.to_markdown(plan)
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(markdown, encoding="utf-8")
        print(f"wrote {args.out}")
    print(json.dumps(plan.as_dict(), ensure_ascii=False, indent=2) if args.json else markdown)
    return 0


def cmd_hash_diff(args: argparse.Namespace) -> int:
    from .analysis import hash_diff

    try:
        message = bytes.fromhex(args.message)
        diff = bytes.fromhex(args.diff)
        target = bytes.fromhex(args.target) if args.target else None
        result = hash_diff.sample_hash_differential(
            args.algorithm, message, diff,
            samples=args.samples, target=target, seed=args.seed,
        ).as_dict()
    except Exception as exc:
        print(f"hash diff failed: {exc}")
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"算法: {result['algorithm']}  样本: {result['samples']}")
        print(f"输入差: {result['message_diff']}")
        if result["target_diff"]:
            print(f"目标差: {result['target_diff']}  命中: {result['target_hits']}  "
                  f"概率: {result['probability']}")
        print("高频输出差:")
        for item in result["top_differences"]:
            print(f"  {item['diff']}  x{item['count']}")
        print(result.get("message") or "")
    return 0


def cmd_hash_modify(args: argparse.Namespace) -> int:
    from .analysis import hash_diff

    try:
        block = bytes.fromhex(args.block)
        if args.algorithm == "md5":
            if args.target_b is None:
                raise ValueError("MD5 requires --target-b")
            result = hash_diff.modify_md5_word(block, args.step, int(args.target_b, 16))
            actual = result["actual_b"]
        elif args.algorithm == "sha1":
            if args.target_a is None:
                raise ValueError("SHA-1 requires --target-a")
            result = hash_diff.modify_sha1_word(block, args.step, int(args.target_a, 16))
            actual = result["actual_a"]
        else:
            raise ValueError("hash-modify currently supports md5 and sha1")
    except Exception as exc:
        print(f"hash modify failed: {exc}")
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"ok={result['ok']} word[{result['word_index']}]={result['word_value']} "
              f"actual={actual}")
    return 0 if result["ok"] else 2


def cmd_impossible_check(args: argparse.Namespace) -> int:
    from .analysis import impossible

    try:
        if args.search_single_bit:
            result = impossible.search_single_bit(
                args.cipher, args.rounds, max_pairs=args.max_pairs,
                seed=args.seed, timeout=min(args.timeout, 5.0),
                workers=args.workers,
            )
        else:
            if args.input_diff is None or args.output_diff is None:
                raise ValueError("provide --input-diff and --output-diff, or use --search-single-bit")
            result = impossible.check_for(
                args.cipher, args.rounds,
                int(args.input_diff, 16), int(args.output_diff, 16),
                timeout=args.timeout, workers=args.workers,
            ).as_dict()
    except Exception as exc:
        print(f"impossible check failed: {exc}")
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"算法: {result['cipher']}  轮数: {result['rounds']}  "
              f"状态: {result['status']}  impossible={result.get('impossible')}")
        print(f"输入: {result.get('input_diff')}  输出: {result.get('output_diff')}")
        print(f"用时: {result.get('solve_seconds', '-')}s")
        print(result.get("message") or "")
        if result.get("checked_pairs") is not None:
            print(f"检查对数: {result['checked_pairs']}")
    return 0


def cmd_division_search(args: argparse.Namespace) -> int:
    from .analysis import division, integral_eval

    try:
        active = integral_eval.parse_bits(args.active_bits)
        bits = integral_eval.parse_bits(args.bits) if args.bits else None
        result = division.search_for(
            args.cipher,
            args.rounds,
            active,
            timeout=args.timeout,
            workers=args.workers,
            bits=bits,
        ).as_dict()
    except Exception as exc:
        print(f"division search failed: {exc}")
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"算法: {result['cipher']}  轮数: {result['rounds']}  "
              f"活跃位: {len(result['active_bits'])}  检查位: {result['checked_bits']}")
        print(f"平衡位: {result['balanced_bits_count']}  mask={result['balanced_mask']}")
        print(f"位列表: {result['balanced_bits']}")
        print(f"用时: {result['solve_seconds']}s  状态: {result['status']}")
        print(result.get("message") or "")
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    result = run_search(
        args.cipher,
        args.method,
        args.rounds,
        objective=args.objective,
        timeout=args.timeout,
        engine=args.engine,
        input_diff=args.input_diff,
        output_diff=args.output_diff,
    )
    _print_search(result)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("status") in ("optimal", "feasible", "heuristic") else 2


def cmd_compare(args: argparse.Namespace) -> int:
    if args.cipher.lower() != "present":
        print("目前 compare 只支持 PRESENT 差分特征（SAT/CP-SAT/MILP）")
        return 1
    engines = [e.strip().lower() for e in args.engines.split(",") if e.strip()]
    if not engines:
        print("至少指定一个 engine，例如 --engines sat,cpsat,milp")
        return 1
    labels = {"sat": "SAT", "cpsat": "CP-SAT", "smt": "SMT", "milp": "MILP"}
    if args.record:
        exp = pipeline.run_comparison(
            _conn(), args.cipher, method=args.method,
            max_rounds=args.max_rounds, engines=engines,
            objective=args.objective, timeout=args.timeout,
        )
        print(json.dumps(
            {"id": exp["id"], "slug": exp["slug"], "status": exp["status"],
             "best": exp.get("best_result"), "report_path": exp.get("report_path")},
            ensure_ascii=False, indent=2,
        ))
        return 0 if exp.get("status") == "completed" else 2
    rows = []
    for r in range(1, args.max_rounds + 1):
        row: Dict[str, Any] = {"rounds": r}
        for engine in engines:
            try:
                result = run_search(
                    args.cipher,
                    args.method,
                    r,
                    objective=args.objective,
                    timeout=args.timeout,
                    engine=engine,
                )
                row[engine] = {
                    "status": result.get("status"),
                    "probability_log2": result.get("probability_log2"),
                    "active_sboxes": result.get("active_sboxes"),
                    "seconds": result.get("solve_seconds"),
                }
            except Exception as exc:  # pragma: no cover - defensive
                row[engine] = {"status": "error", "message": str(exc)}
        solved = [row[e] for e in engines if e in row]
        optimal = [x for x in solved if x.get("status") == "optimal"]
        agree = (
            len(optimal) == len(engines)
            and len({x.get("probability_log2") for x in optimal}) == 1
            and len({x.get("active_sboxes") for x in optimal}) == 1
        )
        row["agree"] = agree
        rows.append(row)
        parts = []
        for engine in engines:
            info = row[engine]
            parts.append(
                f"{labels.get(engine, engine)}: {info.get('status')} "
                f"2^({info.get('probability_log2')}) {info.get('seconds')}s"
            )
        print(f"{r:>2} 轮  " + "  |  ".join(parts) + f"  {'OK' if agree else 'DIFF'}")
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0 if rows and all(r.get("agree") for r in rows) else 2


def cmd_research(args: argparse.Namespace) -> int:
    conn = _conn()
    exp = pipeline.run_experiment(
        conn,
        args.cipher,
        method=args.method,
        max_rounds=args.max_rounds,
        objective=args.objective,
        timeout=args.timeout,
        variant=args.variant,
        name=args.name,
        engine=args.engine,
    )
    print(f"实验 #{exp['id']} {exp['slug']} 状态={exp['status']}")
    best = exp.get("best_result") or {}
    metric = "correlation" if args.method == "linear" else "probability"
    value = best.get("correlation_log2") if args.method == "linear" else best.get("probability_log2")
    print(f"最佳轮数={best.get('rounds')} active={best.get('active_sboxes')} {metric}=2^({value})")
    print(f"报告: {exp.get('report_path')}")
    bc = exp.get("benchmark_comparison") or {}
    print(f"基准对比: {bc.get('verdict')} - {bc.get('note')}")
    return 0


def cmd_experiments(args: argparse.Namespace) -> int:
    conn = _conn()
    rows = pipeline.list_experiments(conn, args.limit)
    if not rows:
        print("还没有实验记录。先运行 `symagent research --cipher present --max-rounds 4`。")
        return 0
    for exp in rows:
        best = exp.get("best_result") or {}
        print(
            f"#{exp['id']:>3} {exp['slug']:<42} {exp['status']:<10} "
            f"best_round={best.get('rounds')} active={best.get('active_sboxes')} "
            f"prob=2^({best.get('probability_log2')})"
        )
    return 0


def cmd_evidence_sign(args: argparse.Namespace) -> int:
    conn = _conn()
    if args.all:
        result = evidence.sign_all_evidence(conn, limit=args.limit)
    else:
        if args.ident is None:
            print("需要证据 id，或使用 --all")
            return 2
        try:
            result = evidence.sign_evidence(conn, args.ident)
        except ValueError as exc:
            print(str(exc))
            return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok", True) else 2


def cmd_evidence_export(args: argparse.Namespace) -> int:
    conn = _conn()
    result = evidence.export_manifest(conn, path=args.out, limit=args.limit,
                                      verify=not args.no_verify)
    print(json.dumps(
        {k: v for k, v in result.items() if k != "items"},
        ensure_ascii=False, indent=2,
    ))
    return 0


def cmd_campaign_start(args: argparse.Namespace) -> int:
    conn = _conn()
    result = campaign.start(
        conn, args.title, args.goal, steps=args.steps,
        timeout=args.timeout, budget_tokens=args.budget_tokens,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_campaign_list(args: argparse.Namespace) -> int:
    rows = campaign.list_campaigns()
    for row in rows:
        print(f"{row.get('id')}  {row.get('status'):<8} {row.get('slug')}  {row.get('title')}")
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


def cmd_campaign_show(args: argparse.Namespace) -> int:
    row = campaign.get_campaign(args.ident)
    if not row:
        print(f"campaign not found: {args.ident}")
        return 1
    print(json.dumps(row, ensure_ascii=False, indent=2))
    return 0


def cmd_campaign_branch(args: argparse.Namespace) -> int:
    conn = _conn()
    result = campaign.suggest_branches(
        conn, args.ident, n=args.branches, timeout=args.timeout,
        budget_tokens=args.max_tokens, parent=args.parent,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_campaign_tree(args: argparse.Namespace) -> int:
    result = campaign.tree(_conn(), args.ident)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result.get("ok"):
        print(campaign.tree_text(result))
    else:
        print(result.get("error", "campaign tree error"))
    return 0 if result.get("ok") else 2


def cmd_campaign_observe(args: argparse.Namespace) -> int:
    conn = _conn()
    result = campaign.observe(conn, args.ident, timeout=args.timeout,
                              budget_tokens=args.max_tokens)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_campaign_run(args: argparse.Namespace) -> int:
    conn = _conn()
    result = campaign.run(
        conn, args.ident, steps=args.steps, autonomous=args.autonomous,
        fill=args.fill, timeout=args.timeout, budget_tokens=args.max_tokens,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_review(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = review.review_experiment(conn, args.ident, timeout=args.timeout,
                                          budget_tokens=args.max_tokens)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_novelty(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = novelty.scan(conn, args.ident, since=args.since, limit=args.limit)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_novelty_review(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = novelty.record_review(
            conn, args.ident, args.risk, args.note, reviewer=args.reviewer
        )
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_experiment_reproduce(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = pipeline.reproduction_check(conn, args.ident, tolerance=args.tolerance,
                                             strict=args.strict)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_experiments_repair(args: argparse.Namespace) -> int:
    conn = _conn()
    result = pipeline.repair_stale_experiments(conn, minutes=args.minutes)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_experiments_summary(args: argparse.Namespace) -> int:
    conn = _conn()
    rows = pipeline.experiment_summary(conn)
    if args.markdown or args.out:
        from .research.report import summary_markdown
        from .db import utcnow

        markdown = summary_markdown(rows, utcnow())
        if args.out:
            from pathlib import Path

            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(markdown, encoding="utf-8")
            print(f"wrote {out}")
        else:
            print(markdown)
        return 0
    for row in rows:
        print(
            f"{row['cipher']:<10} {row['method']:<18} best_round={row['best_rounds']:<3} "
            f"value={row['probability_log2']} lower={row['lower_bound_log2']} "
            f"exp=#{row['experiment_id']}"
        )
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


def cmd_experiment(args: argparse.Namespace) -> int:
    conn = _conn()
    exp = pipeline.get_experiment(conn, args.ident)
    if not exp:
        print(f"未找到实验：{args.ident}")
        return 1
    print(json.dumps(
        {
            "id": exp["id"],
            "slug": exp["slug"],
            "status": exp["status"],
            "best_result": exp.get("best_result"),
            "benchmark_comparison": exp.get("benchmark_comparison"),
            "report_path": exp.get("report_path"),
        },
        ensure_ascii=False,
        indent=2,
    ))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    conn = _conn()
    result = health.verify_vectors(conn)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        for item in result["items"]:
            status = item["status"].upper()
            suffix = f": {item['message']}" if item["message"] else ""
            print(f"{status} {item['cipher']}/{item['variant'] or ''}{suffix}")
        print(f"\n{result['passed']}/{result['total']} passed, "
              f"{result['failed']} failed, {result['skipped']} skipped")
    if args.record:
        recorded = pipeline.run_vector_experiments(conn)
        print(f"recorded {len(recorded)} reference-vector experiments")
    return 0 if result["ok"] else 1


def cmd_llm(args: argparse.Namespace) -> int:
    from .agent.llm import LLMClient, LLMError, detect_model_profile

    cfg = load_config()
    llm = cfg.get("llm", {})
    profile = detect_model_profile(
        str(llm.get("model") or ""),
        str(llm.get("base_url") or ""),
        str(llm.get("provider") or ""),
    )
    info = {
        "provider": llm.get("provider") or "(custom)",
        "base_url": llm.get("base_url"),
        "model": llm.get("model"),
        "fast_model": llm.get("fast_model"),
        "reasoning_model": llm.get("reasoning_model"),
        "profile": profile["family"],
        "supports_prefix_cache": profile["supports_prefix_cache"],
        "dynamic_tool_routing": llm.get("dynamic_tool_routing", True),
        "api_key_env": llm.get("api_key_env"),
        "key_present": bool(llm.get("api_key")),
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    if not args.test:
        return 0
    client = LLMClient.from_config(llm)
    try:
        data = client.chat(
            [{"role": "user", "content": "Reply with exactly: SYMAGENT_LLM_OK"}],
            temperature=0,
        )
        rec = usage.record_usage(_conn(), llm.get("provider"), client.model, "llm_test", data)
        msg = ((data.get("choices") or [{}])[0].get("message") or {})
        content = str(msg.get("content") or "")
        rc = str(msg.get("reasoning_content") or "")
        extra = ""
        if rec:
            extra = f" | cache_hit={rec.get('cache_hit_tokens', 0)} reasoning_tok={rec.get('reasoning_tokens', 0)} cost=${rec.get('estimated_cost_usd', 0):.6f}"
        if rc:
            extra += f" | reasoning_preview={rc[:80]!r}"
        print(f"test: ok, reply={content[:200]}{extra}")
        return 0
    except LLMError as exc:
        print(f"test: failed: {exc}")
        return 2


def cmd_agent(args: argparse.Namespace) -> int:
    conn = _conn()
    from .agent.loop import AUTONOMOUS_GOAL, run_agent, run_offline

    cfg = load_config()
    has_llm = bool(cfg["llm"].get("api_key") and cfg["llm"].get("model"))
    if has_llm and not args.offline:
        goal = AUTONOMOUS_GOAL if args.autonomous else args.goal
        result = run_agent(
            conn,
            goal,
            max_tool_rounds=args.max_tool_rounds,
            max_tokens=args.max_tokens,
            max_seconds=args.max_seconds,
            session_id=args.session,
            role=getattr(args, "role", None),
            skills=[x.strip() for x in (getattr(args, "skills", "") or "").split(",") if x.strip()] or None,
            max_concurrent_jobs=getattr(args, "max_concurrent_jobs", 2),
        )
    else:
        if not args.offline:
            print("未配置 LLM（SYMAGENT_LLM_API_KEY / SYMAGENT_LLM_MODEL），切换到离线研究循环。")
        result = run_offline(conn, args.cipher, args.max_rounds, args.objective, args.timeout)
    print(result.get("summary", ""))
    print(f"status={result.get('status')}")
    if result.get("session_id") is not None:
        print(f"session={result['session_id']}")
    return 0 if result.get("status") == "completed" else 1


def cmd_agent_sessions(args: argparse.Namespace) -> int:
    from .agent import sessions

    conn = _conn()
    rows = sessions.list_sessions(conn, limit=args.limit, status=args.status)
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    print(f"{'id':>4} {'status':12} {'tokens':>8} {'tools':>6}  goal")
    print("-" * 100)
    for row in rows:
        print(f"{row['id']:>4} {str(row['status'])[:12]:12} {row['tokens']:>8} "
              f"{row['tool_calls']:>6}  {str(row['goal'])[:60]}")
    return 0


def cmd_agent_compact(args: argparse.Namespace) -> int:
    from .agent import sessions

    conn = _conn()
    try:
        result = sessions.compact(conn, args.session, max_chars=args.max_chars)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_agent_show(args: argparse.Namespace) -> int:
    from .agent import sessions

    conn = _conn()
    row = sessions.get(conn, args.session)
    if not row:
        print(f"error: session not found: {args.session}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(row, ensure_ascii=False, indent=2))
        return 0
    print(f"# session {row['id']} [{row['status']}]")
    print(f"- goal: {row['goal']}")
    print(f"- provider/model: {row.get('provider')}/{row.get('model')}")
    print(f"- tokens={row.get('tokens')} tools={row.get('tool_calls')}")
    print(f"- created={row.get('created_at')} finished={row.get('finished_at')}")
    print("")
    print(row.get("summary") or "(no summary)")
    print("")
    print("## messages")
    for msg in row.get("messages") or []:
        role = msg.get("role")
        content = str(msg.get("content") or "")
        if role == "tool":
            print(f"- tool[{msg.get('tool_call_id')}]: {content[:500]}")
        elif role == "assistant":
            print(f"- assistant: {content[:1000]}")
            for call in msg.get("tool_calls") or []:
                print(f"  - call {call.get('function', {}).get('name')}"
                      f"({str(call.get('function', {}).get('arguments'))[:300]})")
        else:
            print(f"- {role}: {content[:500]}")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    import csv

    conn = _conn()
    rows = query(
        conn,
        "SELECT a.cipher_slug, a.variant, a.attack_type, a.model, a.distinguisher_rounds, "
        "a.rounds_broken, a.total_rounds, a.time_log2, a.data_log2, a.memory_log2, "
        "a.year, a.verified, a.source_slug, p.title AS source_title, p.url AS source_url "
        "FROM attacks a LEFT JOIN papers p ON p.slug=a.source_slug "
        "ORDER BY a.cipher_slug, a.variant, a.attack_type, "
        "COALESCE(a.rounds_broken, a.distinguisher_rounds) DESC",
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "cipher_slug", "variant", "attack_type", "model", "distinguisher_rounds",
        "rounds_broken", "total_rounds", "time_log2", "data_log2", "memory_log2",
        "year", "verified", "source_slug", "source_title", "source_url",
    ]
    with out.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r[k] for k in fields})
    print(f"exported {len(rows)} records -> {out}")
    return 0


def cmd_datasette(args: argparse.Namespace) -> int:
    import shutil
    import subprocess

    exe = shutil.which("datasette")
    if not exe:
        candidate = Path(sys.executable).parent / ("datasette.exe" if sys.platform == "win32" else "datasette")
        exe = str(candidate) if candidate.exists() else None
    if not exe:
        print("Datasette 未安装。运行：.venv\\Scripts\\python.exe -m pip install datasette")
        return 1
    cmd = [exe, str(DB_PATH), "--host", args.host, "--port", str(args.port)]
    meta = ROOT / "configs" / "datasette-metadata.json"
    if meta.exists():
        cmd += ["--metadata", str(meta)]
    cmd += ["--setting", "default_page_size", "50", "--setting", "max_returned_rows", "5000"]
    print("Datasette:", " ".join(cmd))
    print(f"打开 http://{args.host}:{args.port}  （只读探索 SQLite；Ctrl+C 停止）")
    import os

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        return subprocess.run(cmd, env=env).returncode
    except KeyboardInterrupt:
        return 0


def cmd_web(args: argparse.Namespace) -> int:
    import socket
    import webbrowser
    from .web.app import run_server

    host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1")
    port = int(getattr(args, "port", 8000) or 8000)
    debug = bool(getattr(args, "debug", False))
    open_browser = not bool(getattr(args, "no_browser", False))

    # If SymAgent Web is already listening on host:port, just open the browser cleanly.
    already_up = False
    try:
        with socket.create_connection((host, port), timeout=0.35):
            already_up = True
    except OSError:
        already_up = False

    if already_up:
        url = f"http://{host}:{port}"
        print(f"SymAgent Web 工作台已在运行：{url}")
        if open_browser:
            webbrowser.open(url)
        return 0

    run_server(host=host, port=port, debug=debug, open_browser=open_browser)
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    from .mcp_server import main as mcp_main

    mcp_main()
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    conn = _conn()
    print("[1/3] 导入知识库 ...")
    kb.ingest_all(conn)
    print("[2/3] 校验参考实现 ...")
    from .ciphers import create_cipher as _create

    rows = query(conn, "SELECT * FROM test_vectors")
    for row in rows:
        if row["cipher_slug"] not in supported():
            continue
        try:
            cipher = _create(row["cipher_slug"], row["key_hex"], row["variant"])
            got = cipher.encrypt_hex(row["plaintext_hex"])
            good = got.lower() == (row["ciphertext_hex"] or "").lower()
            conn.execute("UPDATE test_vectors SET verified=? WHERE id=?", (1 if good else 0, row["id"]))
        except Exception:
            conn.execute("UPDATE test_vectors SET verified=0 WHERE id=?", (row["id"],))
    conn.commit()
    print("[3/3] 运行 PRESENT 差分特征自动研究 ...")
    exp = pipeline.run_experiment(conn, "present", "differential", max_rounds=args.max_rounds, timeout=args.timeout)
    best = exp.get("best_result") or {}
    print(f"\n完成。实验 #{exp['id']}，最佳 {best.get('rounds')} 轮，active={best.get('active_sboxes')}，"
          f"概率=2^({best.get('probability_log2')})")
    print(f"报告：{exp.get('report_path')}")
    print("启动面板：symagent web")
    return 0


def cmd_living_memory(args: argparse.Namespace) -> int:
    conn = _conn()
    if args.sync:
        print(json.dumps(living_memory.sync_from_db(conn), ensure_ascii=False, indent=2))
    if args.append:
        raw = args.append
        if ":" in raw and " " not in raw.split(":", 1)[0]:
            name, text = raw.split(":", 1)
        else:
            name, text = (args.name or "GRAVEYARD"), raw
        try:
            res = living_memory.append(name, text)
        except (ValueError, living_memory.MemoryBudgetError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.archive:
        try:
            res = living_memory.archive(args.archive, matcher=args.contains)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.json:
        print(json.dumps({"status": living_memory.status(), "files": living_memory.read_all()},
                         ensure_ascii=False, indent=2))
    else:
        print(living_memory.markdown())
    return 0


def cmd_library_add(args: argparse.Namespace) -> int:
    conn = _conn()
    paths: list[Path] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_dir():
            for pattern in ("*.pdf", "*.PDF", "*.txt", "*.md"):
                paths.extend(sorted(p.glob(pattern)))
        else:
            paths.append(p)
    if not paths:
        print("error: no PDF/TXT/MD files found", file=sys.stderr)
        return 2
    result = library.add_files(
        conn, paths, paper_slug=args.paper_slug, title=args.title, authors=args.authors,
        year=args.year, venue=args.venue, topic=args.topic, source_url=args.source_url,
    )
    if args.ingest:
        kb.ingest_all(conn)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not result["errors"] else 1


def cmd_library_list(args: argparse.Namespace) -> int:
    conn = _conn()
    papers = library.list_papers(conn, limit=args.limit)
    if args.json:
        print(json.dumps({"stats": library.stats(conn), "papers": papers}, ensure_ascii=False, indent=2))
    else:
        print(library.markdown_papers(papers))
    return 0


def cmd_library_search(args: argparse.Namespace) -> int:
    conn = _conn()
    hits = library.search(conn, args.query, limit=args.limit, paper=args.paper)
    if args.json:
        print(json.dumps(hits, ensure_ascii=False, indent=2))
    else:
        for hit in hits:
            print(f"[{hit['paper_id'][:12]} p.{hit['page']} score={hit['score']}] {hit['title']}")
            print(" ", hit["snippet"][:240])
    return 0


def cmd_library_read(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        res = library.read_pages(conn, args.paper, pages=args.pages, max_chars=args.max_chars)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"# {res['title']}  pages={res['pages_included']}/{res['total_pages']}")
        print(res["text"])
    return 0


def cmd_library_cards(args: argparse.Namespace) -> int:
    conn = _conn()
    cards = library.list_cards(conn, status=args.status or None, paper=args.paper, limit=args.limit)
    if args.json:
        print(json.dumps(cards, ensure_ascii=False, indent=2))
    else:
        print(library.markdown_cards(cards))
    return 0


def cmd_library_card_add(args: argparse.Namespace) -> int:
    conn = _conn()
    body = args.body or ""
    if args.body_file:
        body = Path(args.body_file).read_text(encoding="utf-8")
    try:
        card = library.add_card(
            conn, args.paper, args.title, body, pages=args.pages or "",
            created_by=args.created_by or "human", approve=bool(args.approve),
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(card, ensure_ascii=False, indent=2))
    return 0


def cmd_library_card_auto(args: argparse.Namespace) -> int:
    conn = _conn()
    targets = library.list_papers(conn, limit=200) if args.all else [library.get_paper(conn, args.paper or "")]
    results = []
    for paper in targets:
        if not paper:
            continue
        try:
            results.append({"paper_id": paper["paper_id"], **library.auto_excerpt_card(conn, paper["paper_id"])})
        except ValueError as exc:
            results.append({"paper_id": paper["paper_id"], "created": False, "error": str(exc)})
    print(json.dumps({"ok": True, "processed": len(results), "created": sum(1 for r in results if r.get("created")),
                      "results": results}, ensure_ascii=False, indent=2))
    return 0


def cmd_library_card_review(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        if args.withdraw:
            card = library.withdraw_card(conn, args.card_id, reviewer=args.reviewer or "human",
                                         note=args.note or "")
        else:
            card = library.review_card(conn, args.card_id, approve=bool(args.approve),
                                       reviewer=args.reviewer or "human", note=args.note or "")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(card, ensure_ascii=False, indent=2))
    return 0


def cmd_compute_submit(args: argparse.Namespace) -> int:
    conn = _conn()
    code = None
    if args.code:
        code = args.code
    elif args.file:
        code = Path(args.file).read_text(encoding="utf-8")
    if not code:
        print("error: provide --code or --file", file=sys.stderr)
        return 2
    try:
        job = async_compute.submit_job(
            conn, code=code, timeout=args.timeout, label=args.label,
            args=args.arg or [], max_concurrent=args.max_concurrent,
        )
    except async_compute.ComputeLimitError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.wait:
        job = async_compute.wait_job(conn, job["job_id"], timeout=args.wait)
    job.pop("code", None)
    print(json.dumps(job, ensure_ascii=False, indent=2))
    return 0


def cmd_compute_list(args: argparse.Namespace) -> int:
    conn = _conn()
    jobs = async_compute.list_jobs(conn, status=args.status, limit=args.limit)
    if args.json:
        print(json.dumps(jobs, ensure_ascii=False, indent=2))
    else:
        print(async_compute.markdown_jobs(jobs))
    return 0


def cmd_compute_show(args: argparse.Namespace) -> int:
    conn = _conn()
    job = async_compute.get_job(conn, args.job_id)
    if not job:
        print(f"error: compute job not found: {args.job_id}", file=sys.stderr)
        return 2
    job.pop("code", None)
    if args.output:
        try:
            print(json.dumps(async_compute.read_output(conn, args.job_id, args.output),
                             ensure_ascii=False, indent=2))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0
    print(json.dumps(job, ensure_ascii=False, indent=2))
    return 0


def cmd_compute_cancel(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        job = async_compute.cancel_job(conn, args.job_id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    job.pop("code", None)
    print(json.dumps(job, ensure_ascii=False, indent=2))
    return 0


def cmd_compute_wait(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        job = async_compute.wait_job(conn, args.job_id, timeout=args.timeout)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    job.pop("code", None)
    print(json.dumps(job, ensure_ascii=False, indent=2))
    return 0 if job.get("status") == "completed" and not job.get("waited_timed_out") else 1


def cmd_roles(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps(roles.list_roles(), ensure_ascii=False, indent=2))
    else:
        print(roles.markdown_roles())
    return 0


def cmd_skills(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps(skills_lib.list_skills(), ensure_ascii=False, indent=2))
    else:
        print(skills_lib.markdown_list())
    return 0


def cmd_skill_show(args: argparse.Namespace) -> int:
    skill = skills_lib.get_skill(args.name)
    if not skill:
        print(f"error: skill not found: {args.name}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(skill, ensure_ascii=False, indent=2))
    else:
        print(f"# {skill['name']}\n\n{skill['description']}\n\n{skill['content']}")
    return 0


def cmd_team(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        roles_seq = team.parse_roles(args.roles)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = team.run(
        conn, args.goal, roles_seq,
        cipher=args.cipher, method=args.method,
        max_tool_rounds=args.max_tool_rounds, max_tokens=args.max_tokens,
        max_seconds_per_role=args.max_seconds_per_role, total_seconds=args.total_seconds,
    )
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(team.markdown_run(result), encoding="utf-8")
        print(f"wrote {args.out}")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    else:
        print(team.markdown_run(result))
    return 0 if result.get("status") == "completed" else 1


def cmd_team_runs(args: argparse.Namespace) -> int:
    conn = _conn()
    rows = team.list_runs(conn, limit=args.limit)
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for row in rows:
            print(f"{row['id']:>4} {row['status']:10} {row['slug']:36} {'->'.join(row['roles'])} | {str(row['goal'])[:50]}")
    return 0


def cmd_team_show(args: argparse.Namespace) -> int:
    conn = _conn()
    run = team.get_run(conn, args.ident)
    if not run:
        print(f"error: team run not found: {args.ident}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(run, ensure_ascii=False, indent=2, default=str))
    else:
        print(team.markdown_run(run))
    return 0


def cmd_team_resume(args: argparse.Namespace) -> int:
    conn = _conn()
    try:
        result = team.run_existing(
            conn, args.ident, resume=True,
            max_tool_rounds=args.max_tool_rounds, max_seconds_per_role=args.max_seconds_per_role,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    else:
        print(team.markdown_run(result))
    return 0 if result.get("status") == "completed" else 1


def cmd_repro_paper(args: argparse.Namespace) -> int:
    from .analysis import paper_repro_suite

    if args.list or not args.paper:
        items = paper_repro_suite.list_reproductions()
        if args.category:
            items = [it for it in items if args.category.lower() in it["category"].lower()]
        if args.json:
            print(json.dumps(items, ensure_ascii=False, indent=2))
        else:
            print(f"# 可运行论文复现套件（共 {len(items)} 篇）")
            for idx, it in enumerate(items, 1):
                print(f"{idx:2d}. [{it['category']}] {it['paper_slug']} -> {it['skill_name']}")
        return 0
    try:
        res = paper_repro_suite.run_reproduction(args.paper)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"paper: {res['paper_slug']}")
        print(f"skill: {res['skill_name']}")
        print(f"verified: {res['verified']} ({res['elapsed_seconds']}s)")
        print(f"boundary: {res['scope_boundary']}")
        print(json.dumps(res["metrics"], ensure_ascii=False, indent=2))
    return 0 if res.get("verified") else 1


def cmd_blind_bench(args: argparse.Namespace) -> int:
    from .analysis import blind_bench

    res = blind_bench.run_blind_discovery_benchmark(timeout=float(args.timeout), seed=int(args.seed))
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"# {res['benchmark']} (seed={res['seed']}) — {res['passed_challenges']}/{res['total_challenges']} ({res['score_pct']}%)")
        for r in res["results"]:
            mark = "PASS" if r["passed"] else "FAIL"
            print(f"  [{mark}] {r['challenge']:<35} ({r['domain']}) {r['elapsed_seconds']}s")
    return 0 if res.get("verified") else 2


def cmd_semantic_search(args: argparse.Namespace) -> int:
    from . import semantic_search

    res = semantic_search.hybrid_search(_conn(), args.query, kind=args.kind, limit=int(args.limit))
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"# 混合语义检索：{res['query']}（概念扩展：{', '.join(res['expanded_concepts']) or '无'}；索引 {res['total_docs_indexed']} 条）")
        for idx, hit in enumerate(res["results"], 1):
            print(f"{idx:2d}. [{hit['kind']}] {hit['slug']} — {hit['title']} (rrf={hit['rrf_score']})")
    return 0


def cmd_export_model(args: argparse.Namespace) -> int:
    from .analysis import model_exporter

    res = model_exporter.export_all_formats(
        args.preset, rounds=int(args.rounds), verify_live=not args.no_verify, include_content=bool(args.out_dir)
    )
    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        ext_map = {"dimacs_cnf": "cnf", "smt_lib2": "smt2", "cplex_lp": "lp", "minizinc": "mzn"}
        for key, ext in ext_map.items():
            text = res["exports"][key].pop("content", "")
            p = out_dir / f"{args.preset}_{args.rounds}r.{ext}"
            p.write_text(text, encoding="utf-8")
            res["exports"][key]["file"] = str(p)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"# CipherDAG 多格式形式化模型导出：{args.preset} ({args.rounds}r) verified={res['verified']}")
        for k, v in res["exports"].items():
            print(f"  - {k}: verified={v['verified']} ({v['elapsed_seconds']}s)")
    return 0 if res.get("verified") else 2


def cmd_evolve_distinguisher(args: argparse.Namespace) -> int:
    from .analysis import evolve_distinguisher

    res = evolve_distinguisher.evolve_differential_linear(
        args.cipher, rounds=int(args.rounds),
        population_size=int(args.population), generations=int(args.generations),
        eval_samples=int(args.eval_samples), heldout_samples=int(args.heldout_samples),
        seed=int(args.seed),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"# 进化区分器：{res['cipher']} {res['rounds']}r -> in={res['best_input_diff_hex']} out={res['best_output_mask_hex']} heldout_corr={res['heldout_signed_corr']} (z={res['heldout_z_score']}, verified={res['verified']})")
    return 0 if res.get("verified") else 2


def _print_copilot_result(res: Dict[str, Any], plan_only: bool) -> None:
    print(res.get("summary_md") or "")
    if plan_only:
        print("\n## 🗺️ 自主规划步骤预览")
        for s in res.get("plan") or []:
            print(f"  {s['step']}. {s['title']}  [{s['tool']}] — {s['reason']}")
    print(f"\n[引擎: {res.get('engine_used')} | 状态: {res.get('status')} | 耗时: {res.get('elapsed_seconds')}s]")


def cmd_ask(args: argparse.Namespace) -> int:
    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    joined = " ".join(args.prompt or []).strip()

    if not joined:
        llm_info = copilot.llm_status()
        print("✨ SymAgent 智能密码分析副驾（交互模式）")
        print(f"   模式: {args.mode} | LLM: {'已配置 ' + llm_info['model'] if llm_info['configured'] else '离线自主引擎就绪（免 API Key）'}")
        print("   直接输入你想分析的密码学问题；输入数字 1/2/3 可一键执行推荐下一步；输入 exit 退出。\n")
        print("示例问题：")
        for idx, m in enumerate(copilot.QUICK_MISSIONS[:3], start=1):
            print(f"  [{idx}] {m['prompt']}")
        last_followups = [m["prompt"] for m in copilot.QUICK_MISSIONS[:3]]
        while True:
            try:
                user_line = input("\nSymAgent> ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\n已退出智能副驾。")
                return 0
            if not user_line:
                continue
            if user_line.lower() in ("exit", "quit", "q", "bye"):
                print("已退出智能副驾。")
                return 0
            if user_line.isdigit() and 1 <= int(user_line) <= len(last_followups):
                user_line = last_followups[int(user_line) - 1]
                print(f"→ 执行：{user_line}")
            res = copilot.execute_copilot_request(
                conn,
                user_line,
                mode=args.mode,
                plan_only=bool(args.plan_only),
                max_tool_rounds=int(args.max_tool_rounds),
            )
            _print_copilot_result(res, bool(args.plan_only))
            if res.get("followups"):
                last_followups = list(res["followups"])
                print("\n快捷追问（直接输入编号 1/2/3）：")
                for idx, f in enumerate(last_followups, start=1):
                    print(f"  [{idx}] {f}")

    res = copilot.execute_copilot_request(
        conn,
        joined,
        mode=args.mode,
        plan_only=bool(args.plan_only),
        max_tool_rounds=int(args.max_tool_rounds),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    else:
        _print_copilot_result(res, bool(args.plan_only))
    return 0 if res.get("status") in ("completed", "planned") else 1


def cmd_quickstart(args: argparse.Namespace) -> int:
    from .analysis import paper_repro_suite
    from .agent import tools as agent_tools

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    stats = kb.stats(conn)
    llm_info = copilot.llm_status()
    cards_row = query(conn, "SELECT COUNT(*) AS n FROM method_cards")
    cards_total = int(cards_row[0]["n"]) if cards_row else 0
    repro_total = len(paper_repro_suite.list_reproductions())
    skills_total = len(skills_lib.list_skills())
    tools_total = len(agent_tools.TOOL_SCHEMAS)

    payload = {
        "ciphers": stats.get("ciphers", 0),
        "verified_vectors": stats.get("verified_vectors", 0),
        "papers": stats.get("papers", 0),
        "standards": stats.get("standards", 0),
        "attacks": stats.get("attacks", 0),
        "method_cards": cards_total,
        "skills": skills_total,
        "reproducible_papers": repro_total,
        "agent_tools": tools_total,
        "llm": llm_info,
        "quick_missions": copilot.QUICK_MISSIONS,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print("============================================================")
    print("  ◈ SymAgent · 30 秒快速上手指南（零门槛自主密码分析平台）")
    print("============================================================")
    print(f"📦 当前规模：{payload['ciphers']} 个核验算法 | {payload['verified_vectors']} 组官方测试向量 | "
          f"{payload['papers']} 篇文献 | {payload['reproducible_papers']} 篇可运行论文复现")
    print(f"🧰 智能工具：{payload['method_cards']} 张可执行方法卡 | {payload['skills']} 套技能包 | "
          f"{payload['agent_tools']} 个 Agent 工具 | {payload['attacks']} 条攻击基准")
    if llm_info["configured"]:
        print(f"🤖 模型状态：已接入 LLM（{llm_info['model']} @ {llm_info['base_url']}），`symagent ask` 自动启用完整智能体")
    else:
        print("⚡ 模型状态：离线自主副驾模式就绪（无需 API Key 即可自动规划并执行全部求解/验证）")
        print("   （可选：在 .env 配置 LLM API Key 后，auto 模式将自动升级为大模型 ReAct 自主规划）")

    print("\n🚀 方式一：AI 选题推荐 + 自主科研团队统筹 + 一键导出 Overleaf 论文包")
    print('   symagent recommend-topics                              # AI 自动推荐高价值空白课题')
    print('   symagent director "研究 Ascon-AEAD128 的差分-线性边界"  # 提主题自动建组并行求解')
    print('   symagent draft-paper 1 --style zh_thesis --out paper.zip # 一键生成 Overleaf 论文包')
    print('   symagent autopipeline --top 2 --mode local             # 全自动无人值守批量科研')
    print('   symagent watch add "Ascon differential-linear"         # 课题防撞车监控')
    print("\n💬 方式二：命令行一句话或交互式多轮副驾")
    for m in copilot.QUICK_MISSIONS[:3]:
        print(f'   symagent ask "{m["prompt"]}"')
    print("   symagent ask")
    print("\n🌐 方式三：启动可视化 Web 工作台（首启自动零配置建库）")
    print("   symagent web    # http://127.0.0.1:8000 (/director · /research-gate · /copilot)")
    return 0


def cmd_blind_review(args: argparse.Namespace) -> int:
    from . import blind_review

    conn = _conn()
    if args.action == "list":
        rows = blind_review.list_reviews(conn, limit=30)
        if args.json:
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        else:
            for r in rows:
                print(f"#{r['id']:>3} [{r['final_verdict'] or r['status']:20}] {r['title']} (reviewer={r['reviewer']})")
            if not rows:
                print("暂无盲审记录。")
        return 0
    if args.id is None:
        print("error: --id is required", file=sys.stderr)
        return 2
    if args.action == "brief":
        res = blind_review.get_blind_brief(conn, args.id)
    else:
        res = blind_review.reconcile_review(conn, args.id, resolution_note=args.note)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="symagent",
        description="SymAgent 对称密码自动研究平台（直接运行 symagent 启动 Web 工作台并自动打开浏览器，或附加子命令进行命令行工作）",
    )
    sub = p.add_subparsers(dest="command", required=False)

    sub.add_parser("init", help="初始化数据库并导入知识库").set_defaults(func=cmd_init)
    ing = sub.add_parser("ingest", help="重新导入 kb/ 下的 YAML 资料")
    ing.add_argument("--prune", action="store_true", help="删除 YAML 中已不存在的论文（跳过被攻击记录引用的）")
    ing.set_defaults(func=cmd_ingest)

    pa = sub.add_parser("paper-add", help="手动添加一篇论文到 kb/literature/user.yaml")
    pa.add_argument("--title", required=True)
    pa.add_argument("--authors", default="")
    pa.add_argument("--year", type=int, default=None)
    pa.add_argument("--venue", default="")
    pa.add_argument("--url", default="")
    pa.add_argument("--category", default="user")
    pa.add_argument("--subcategory", default="manual")
    pa.add_argument("--abstract", default="")
    pa.add_argument("--tags", default="", help="逗号分隔")
    pa.add_argument("--notes", default="")
    pa.add_argument("--slug", default=None)
    pa.add_argument("--status", default="user")
    pa.add_argument("--ingest", action="store_true", help="添加后立即导入数据库")
    pa.set_defaults(func=cmd_paper_add)

    pe = sub.add_parser("paper-enrich", help="按标题精确匹配 Crossref，补全缺失的 URL/摘要")
    pe.add_argument("--limit", type=int, default=20)
    pe.add_argument("--apply", action="store_true", help="写入 enrichment.yaml；缺省只 dry-run")
    pe.add_argument("--ingest", action="store_true", help="写入后立即导入数据库")
    pe.set_defaults(func=cmd_paper_enrich)

    pab = sub.add_parser("paper-abstracts", help="从 OpenAlex 补全缺失的论文摘要")
    pab.add_argument("--limit", type=int, default=50)
    pab.add_argument("--apply", action="store_true", help="写入 enrichment.yaml；缺省只 dry-run")
    pab.add_argument("--ingest", action="store_true", help="写入后立即导入数据库")
    pab.set_defaults(func=cmd_paper_abstracts)

    pp = sub.add_parser("paper-promote", help="把 inbox/github 草稿提升到 user.yaml 并分类")
    pp.add_argument("--slug", required=True)
    pp.add_argument("--category", default="1.1")
    pp.add_argument("--subcategory", default="A")
    pp.add_argument("--status", default="indexed")
    pp.add_argument("--ingest", action="store_true")
    pp.set_defaults(func=cmd_paper_promote)

    pr = sub.add_parser("paper-remove", help="从 user/inbox/github 删除一条文献")
    pr.add_argument("--slug", required=True)
    pr.add_argument("--ingest", action="store_true")
    pr.set_defaults(func=cmd_paper_remove)

    up = sub.add_parser("update", help="自动检索官方源并写入文献 inbox/GitHub")
    up.add_argument("--query", action="append", default=None, help="检索词；可重复；缺省用内置关键词")
    up.add_argument("--limit", type=int, default=10)
    up.add_argument(
        "--source",
        default="all",
        help="all|both|eprint|github，或逗号分隔，如 openalex,crossref,arxiv",
    )
    up.add_argument("--require", action="append", default=None, help="只保留标题/摘要包含该词的结果；可重复")
    up.add_argument("--dry-run", action="store_true", help="只统计会新增多少条，不写 YAML、不导入")
    up.add_argument("--since", default=None, help="只要该日期之后的条目，例如 2025-01-01")
    up.add_argument("--ingest", action="store_true", help="更新后立即导入数据库")
    up.set_defaults(func=cmd_update)

    la = sub.add_parser(
        "literature-auto",
        help="按知识库缺口自动检索、启发式分类并入库文献",
    )
    la.add_argument("--query", action="append", default=None, help="覆盖缺口查询；可重复")
    la.add_argument("--max-queries", type=int, default=8)
    la.add_argument("--limit", type=int, default=8, help="每个源每个查询返回数")
    la.add_argument(
        "--sources",
        default="crossref,arxiv,openalex,eprint",
        help="逗号分隔；默认 crossref,arxiv,openalex,eprint",
    )
    la.add_argument("--since", default=None, help="起始日期，默认当前年份-2 的 1 月 1 日")
    la.add_argument("--dry-run", action="store_true", help="只检索/分类，不写 YAML、不 ingest")
    la.add_argument("--no-promote", action="store_true", help="只写 inbox，不自动分类到 auto.yaml")
    la.add_argument("--promote-existing", action="store_true",
                    help="也处理本轮之前已在 inbox 的草稿（默认只处理本轮新增）")
    la.add_argument("--no-ingest", action="store_true", help="不刷新数据库")
    la.add_argument("--plan", action="store_true", help="只输出缺口查询计划")
    la.add_argument("--out", default=None, help="写入 Markdown，例如 docs/literature-auto.md")
    la.add_argument("--json", action="store_true")
    la.set_defaults(func=cmd_literature_auto)

    bf = sub.add_parser(
        "literature-backfill",
        aliases=["backfill"],
        help="回填历史文献窗口（默认 2024 至今，ePrint/OpenAlex/Crossref/arXiv/DBLP）",
    )
    bf.add_argument("--start-year", type=int, default=2024)
    bf.add_argument("--end-year", type=int, default=None)
    bf.add_argument("--query", action="append", default=None, help="检索词；可重复")
    bf.add_argument("--limit", type=int, default=8)
    bf.add_argument(
        "--source",
        default=None,
        help="逗号分隔；缺省 eprint,openalex,crossref,arxiv,dblp",
    )
    bf.add_argument("--require", action="append", default=None, help="只保留标题/摘要包含该词的结果；可重复")
    bf.add_argument("--prune", action="store_true", help="先清理与权威条目重复的自动草稿")
    bf.add_argument("--dry-run", action="store_true", help="只报告，不写 YAML、不清理")
    bf.add_argument("--ingest", action="store_true", help="回填后立即导入数据库")
    bf.set_defaults(func=cmd_literature_backfill)

    fr = sub.add_parser("frontier", help="按方向扫描最新文献，生成 docs/frontier.md")
    fr.add_argument("--since", default="2025-01-01")
    fr.add_argument("--limit", type=int, default=5)
    fr.add_argument("--query", action="append", default=None, help="自定义方向；可重复")
    fr.add_argument("--out", default="docs/frontier.md")
    fr.add_argument("--json", action="store_true")
    fr.set_defaults(func=cmd_frontier)

    ex = sub.add_parser("explore", help="生成跨方向可迁移假设；可选跑 bounded pilot")
    ex.add_argument("--since", default="2025-01-01")
    ex.add_argument("--limit", type=int, default=20)
    ex.add_argument("--live", action="store_true", help="对候选做 OpenAlex 最新文献风险检查")
    ex.add_argument("--live-limit", type=int, default=5)
    ex.add_argument("--run-pilot", type=int, default=0, help="运行前 N 个有 pilot 的候选实验")
    ex.add_argument("--pilot-timeout", type=float, default=60.0)
    ex.add_argument("--out", default="docs/exploration-plan.md")
    ex.add_argument("--json", action="store_true")
    ex.set_defaults(func=cmd_explore)

    lp = sub.add_parser("loop", help="自主探索循环：生成假设、风险检查、跑 pilot、写日志")
    lp.add_argument("--since", default="2025-01-01")
    lp.add_argument("--limit", type=int, default=20)
    lp.add_argument("--run-pilots", type=int, default=1)
    lp.add_argument("--allow-proxy", action="store_true")
    lp.add_argument("--rerun", action="store_true")
    lp.add_argument("--timeout", type=float, default=60.0)
    lp.add_argument("--no-fallback", action="store_true", help="没有可跑 direct pilot 时不做轮换实验")
    lp.add_argument("--hybrid", action="store_true", help="用当前 LLM 对 needs_model/proxy_only 做下一轮规划")
    lp.add_argument("--run-approved", type=int, default=0, help="本轮最多执行 N 个已审批计划")
    lp.add_argument("--literature", action="store_true",
                    help="循环开始前先跑一轮 gap-driven 文献自动更新")
    lp.add_argument("--literature-sources", default="openalex,crossref,arxiv,eprint")
    lp.add_argument("--literature-max-queries", type=int, default=8)
    lp.set_defaults(func=cmd_loop)

    gp = sub.add_parser("gpu", help="检查 GPU / PyTorch CUDA 可用性")
    gp.set_defaults(func=cmd_gpu)

    sp = sub.add_parser("sample", help="GPU/CPU 采样估计固定差分概率（GIFT-64）")
    sp.add_argument("--cipher", default="gift")
    sp.add_argument("--rounds", type=int, required=True)
    sp.add_argument("--input-diff", required=True)
    sp.add_argument("--output-diff", required=True)
    sp.add_argument("--samples", type=int, default=1_000_000)
    sp.add_argument("--batch-size", type=int, default=262_144)
    sp.add_argument("--device", default="auto", choices=["auto", "cuda", "cpu"])
    sp.add_argument("--seed", type=int, default=0)
    sp.add_argument("--record", action="store_true", help="写入 experiments 并生成报告/证据")
    sp.set_defaults(func=cmd_sample)

    de = sub.add_parser("distinguisher-eval", help="用新鲜密钥/样本统计复核差分或线性区分器")
    de.add_argument("--cipher", required=True)
    de.add_argument("--variant", default=None, help="例如 SPECK32/64、SIMON32/64、PRESENT-128")
    de.add_argument("--rounds", type=int, default=None, help="约减轮数；省略则跑完整算法")
    de.add_argument("--method", choices=["differential", "linear"], default="differential")
    de.add_argument("--input-diff", default=None)
    de.add_argument("--output-diff", default=None)
    de.add_argument("--input-mask", default=None)
    de.add_argument("--output-mask", default=None)
    de.add_argument("--samples", type=int, default=20000)
    de.add_argument("--seed", type=int, default=None)
    de.add_argument("--key", default=None, help="可选：固定密钥 hex；默认由 seed 派生")
    de.add_argument("--record", action="store_true", help="写入 experiments/runs/results/evidence")
    de.add_argument("--out", default=None, help="写入 Markdown 报告")
    de.add_argument("--json", action="store_true")
    de.set_defaults(func=cmd_distinguisher_eval)

    dv = sub.add_parser("discover", help="跑一条完整闭环：搜索 trail → 独立复核 → fresh-key 统计确认")
    dv.add_argument("--cipher", default="present")
    dv.add_argument("--method", choices=["differential", "linear"], default="differential")
    dv.add_argument("--variant", default=None)
    dv.add_argument("--max-rounds", type=int, default=3)
    dv.add_argument("--samples", type=int, default=20000)
    dv.add_argument("--timeout", type=float, default=60.0)
    dv.add_argument("--seed", type=int, default=None)
    dv.set_defaults(func=cmd_discover)

    ac = sub.add_parser("attack-cost", help="估算区分器到密钥恢复的 Data/Time/Memory 与暴力搜索差距")
    ac.add_argument("--cipher", default="present")
    ac.add_argument("--method", choices=["differential", "linear"], default="differential")
    ac.add_argument("--probability-log2", type=float, default=None)
    ac.add_argument("--correlation-log2", type=float, default=None)
    ac.add_argument("--key-bits", type=int, default=None, help="默认 128；--attack 时从密文变体读取")
    ac.add_argument("--block-bits", type=int, default=None, help="默认 128；--attack 时从密文变体读取")
    ac.add_argument("--guessed-key-bits", type=int, default=0)
    ac.add_argument("--distinguisher-rounds", type=int, default=None)
    ac.add_argument("--key-recovery-rounds", type=int, default=0)
    ac.add_argument("--target-pairs", type=int, default=2)
    ac.add_argument("--filter-bits", type=float, default=0.0)
    ac.add_argument("--partial-cost-log2", type=float, default=0.0)
    ac.add_argument("--memory-bytes", type=float, default=1.0)
    ac.add_argument("--experiment", default=None, help="从已记录实验读取概率/相关性和轮数")
    ac.add_argument("--attack", default=None, help="从知识库攻击记录 id 读取概率/轮数/变体规模")
    ac.add_argument("--out", default=None)
    ac.add_argument("--json", action="store_true")
    ac.set_defaults(func=cmd_attack_cost)

    us = sub.add_parser("usage", help="查看 LLM token 使用统计")
    us.add_argument("--since", default=None, help="例如 2026-12-09")
    us.add_argument("--recent", type=int, default=0, help="同时列出最近 N 条调用")
    us.set_defaults(func=cmd_usage)

    sub.add_parser("stats", help="查看数据库统计").set_defaults(func=cmd_stats)

    cov = sub.add_parser("coverage", help="文献年度/方向覆盖与近年缺口报告")
    cov.add_argument("--start-year", type=int, default=2024)
    cov.add_argument("--end-year", type=int, default=None)
    cov.add_argument("--include-benchmark", action="store_true", default=True, help="包含 benchmark-source（默认）")
    cov.add_argument("--no-benchmark", dest="include_benchmark", action="store_false", help="排除 benchmark-source")
    cov.add_argument("--thin-threshold", type=int, default=2)
    cov.add_argument("--out", default=None, help="写入 Markdown 路径，例如 docs/kb-coverage.md")
    cov.add_argument("--markdown", action="store_true")
    cov.add_argument("--json", action="store_true")
    cov.set_defaults(func=cmd_coverage)

    stt = sub.add_parser("status", help="交接/巡检：统计、后端、最近实验、告警")
    stt.add_argument("--json", action="store_true")
    stt.set_defaults(func=cmd_status)

    da = sub.add_parser("db-audit", help="数据库健康审计：重复、孤儿、FTS、索引、陈旧实验")
    da.add_argument("--json", action="store_true")
    da.add_argument("--out", default=None, help="写入 Markdown，例如 docs/db-audit.md")
    da.add_argument("--fix-indexes", action="store_true", help="补齐缺失索引（安全）")
    da.add_argument("--fix-stale", action="store_true", help="把超过 30 分钟的 running 实验标为 abandoned")
    da.add_argument("--fix-fts", action="store_true", help="重建全文索引")
    da.add_argument("--optimize", action="store_true", help="运行 PRAGMA optimize")
    da.add_argument("--vacuum", action="store_true", help="VACUUM 回收空闲页（会短暂锁库）")
    da.set_defaults(func=cmd_db_audit)

    dbk = sub.add_parser("db-backup", help="用 SQLite 在线备份 API 创建数据库快照")
    dbk.add_argument("--out", default=None, help="备份路径；缺省 data/backups/symagent-*.sqlite3")
    dbk.set_defaults(func=cmd_db_backup)

    doc = sub.add_parser("doctor", help="综合体检：DB、validate、测试向量覆盖、预计算缓存")
    doc.add_argument("--json", action="store_true")
    doc.add_argument("--strict", action="store_true", help="有 warning 时返回非零")
    doc.add_argument("--fix", action="store_true", help="执行 DB 安全维护")
    doc.add_argument("--verify", action="store_true", help="实际运行全量官方测试向量")
    doc.add_argument("--check-cache", action="store_true", help="同时校验 11 项预计算冷启动磁盘缓存是否就绪")
    doc.add_argument("--out", default=None, help="写入 Markdown，例如 docs/validation.md")
    doc.set_defaults(func=cmd_doctor)

    sub.add_parser("backends", help="查看外部求解器/平台后端是否可用").set_defaults(func=cmd_backends)

    f = sub.add_parser("find", aliases=["search-kb"], help="全文检索知识库（FTS5）")
    f.add_argument("query", nargs="+")
    f.add_argument("--kind", choices=["cipher", "standard", "paper", "attack", "template", "method", "skill", "task"], default=None)
    f.add_argument("--limit", type=int, default=10)
    f.set_defaults(func=cmd_search_kb)

    v = sub.add_parser("validate", help="检查知识库数据质量（缺失来源、重复、空轮数）")
    v.add_argument("--limit", type=int, default=40)
    v.add_argument("--json", action="store_true")
    v.add_argument("--strict", action="store_true", help="有 warning 时返回非零")
    v.add_argument("--area", action="append", default=None,
                   help="只看某个区域，例如 attacks/ciphers/standards；可重复")
    v.set_defaults(func=cmd_validate)

    ib = sub.add_parser("inbox", help="📥 管理待审核在线文献草稿箱（list / triage / approve <slug> / dismiss <slug>）")
    ib.add_argument("action", nargs="?", choices=["list", "triage", "approve", "dismiss"], default="list")
    ib.add_argument("slug", nargs="?", default=None, help="要转正或忽略的草稿 slug")
    ib.add_argument("--limit", type=int, default=50)
    ib.add_argument("--auto-dismiss-noise", action="store_true", help="triage 时一键清理重复/低相关噪声草稿")
    ib.add_argument("--auto-approve-recommended", action="store_true", help="triage 时一键批量转正全部推荐论文")
    ib.add_argument("--json", action="store_true")
    ib.set_defaults(func=cmd_inbox)
    cp_p = sub.add_parser("ciphers", help="列出算法（支持按常用/热门/废弃/遗留/学术与家族筛选）")
    cp_p.add_argument("--status", choices=["common", "hot", "deprecated", "legacy", "academic"], default=None, help="按使用定位筛选：common(常用) / hot(热门) / deprecated(废弃) / legacy(遗留) / academic(学术)")
    cp_p.add_argument("--family", default=None, help="按算法家族筛选，例如 block / aead / hash / stream")
    cp_p.add_argument("--json", action="store_true")
    cp_p.set_defaults(func=cmd_ciphers)

    st = sub.add_parser("standards", help="列出算法标准/规范")
    st.add_argument("--org", default=None, help="例如 NIST / ISO/IEC / IETF / SAC/TC260")
    st.add_argument("--algorithm", default=None, help="例如 AES / SM4 / SHA-3")
    st.set_defaults(func=cmd_standards)

    sb = sub.add_parser("sbox", help="查看 S 盒属性/逆表（需先跑 scripts/sbox_analysis.py）")
    sb.add_argument("--name", default=None)
    sb.add_argument("--json", action="store_true")
    sb.set_defaults(func=cmd_sbox)

    cc = sub.add_parser("component-check", help="检查 S 盒/置换/常数组件结构")
    cc.add_argument("--cipher", default=None)
    cc.add_argument("--json", action="store_true")
    cc.add_argument("--out", default=None)
    cc.set_defaults(func=cmd_component_check)

    sub.add_parser("methods", help="查看已实现/计划中的搜索方法").set_defaults(func=cmd_methods)

    mc = sub.add_parser("method-cards", help="查看/检索可执行方法卡（老师 A–K 类）")
    mc.add_argument("--slug", default=None, help="查看单个方法卡，例如 differential")
    mc.add_argument("--category", default=None, help="A..K")
    mc.add_argument("--status", default=None, help="implemented/partial/reference-only/planned")
    mc.add_argument("--json", action="store_true")
    mc.set_defaults(func=cmd_method_cards)

    cap = sub.add_parser("capabilities", help="查看统一能力矩阵（算法/方法/后端/验证器）")
    cap.add_argument("--json", action="store_true")
    cap.set_defaults(func=cmd_capabilities)

    g = sub.add_parser("graph", help="知识图谱：统计、邻域、缺口雷达（可导出 Mermaid）")
    g.add_argument("--focus", default=None, help="节点 id/slug，例如 cipher:sm4 / paper:<slug> / 37")
    g.add_argument("--depth", type=int, default=2)
    g.add_argument("--max-nodes", type=int, default=120)
    g.add_argument("--evidence", action="store_true", help="把证据节点也纳入图")
    g.add_argument("--gaps", action="store_true", help="生成缺口雷达而不是邻域图")
    g.add_argument("--cipher", default=None, help="--gaps 时只看一个算法")
    g.add_argument("--limit", type=int, default=20)
    g.add_argument("--json", action="store_true")
    g.add_argument("--mermaid", action="store_true", help="--focus 时输出 Mermaid")
    g.add_argument("--out", default=None, help="写入 Markdown/Mermaid")
    g.set_defaults(func=cmd_graph)

    gp = sub.add_parser("gaps", help="研究缺口雷达：核验攻击/平台实验/标准/近年文献")
    gp.add_argument("--cipher", default=None)
    gp.add_argument("--limit", type=int, default=20)
    gp.add_argument("--json", action="store_true")
    gp.add_argument("--out", default=None, help="写入 Markdown，例如 docs/research-gaps.md")
    gp.set_defaults(func=cmd_gaps)

    sc = sub.add_parser("scorecard", help="研究就绪度评分卡：KB/证据/广度/LLM 核心")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--no-graph", action="store_true", help="跳过图谱统计（更快）")
    sc.add_argument("--out", default=None, help="写入 Markdown，例如 docs/scorecard.md")
    sc.set_defaults(func=cmd_scorecard)

    ae = sub.add_parser("agent-eval", aliases=["eval"], help="Agent 评测：离线确定性检查 / 可选真实 LLM 任务")
    ae.add_argument("--suite", choices=["offline", "live", "blind", "all"], default="offline")
    ae.add_argument("--limit", type=int, default=2, help="live 任务数（1-4）")
    ae.add_argument("--task", action="append", default=None,
                    help="只跑指定 live task id，可重复；例如 --task live_plan_gift")
    ae.add_argument("--max-tool-rounds", type=int, default=6)
    ae.add_argument("--max-tokens", type=int, default=24000,
                    help="每次任务的总 token 预算（包含 system prompt 与工具 schema）")
    ae.add_argument("--max-seconds", type=float, default=180.0)
    ae.add_argument("--json", action="store_true")
    ae.add_argument("--out", default=None, help="写入 Markdown 报告")
    ae.add_argument("--json-out", default=None, help="写入 JSON 结果")
    ae.set_defaults(func=cmd_agent_eval)

    gs = sub.add_parser("game-start", help="启动本地安全游戏（differential/TKR/IND-CPA）")
    gs.add_argument("--game", choices=["differential", "tkr", "ind-cpa"], default="differential")
    gs.add_argument("--cipher", choices=["gift", "present", "speck"], default="gift")
    gs.add_argument("--rounds", type=int, default=4)
    gs.add_argument("--variant", default=None, help="SPECK 变体，例如 SPECK32/64")
    gs.add_argument("--key-bits", type=int, default=None, help="TKR 缩放密钥空间，默认 16")
    gs.add_argument("--trials", type=int, default=20, help="IND-CPA 轮数")
    gs.add_argument("--threshold", type=float, default=None,
                    help="胜率阈值 log2，例如 -16；缺省 -4*rounds")
    gs.add_argument("--budget", type=int, default=2000, help="oracle 查询预算")
    gs.add_argument("--samples", type=int, default=30000)
    gs.add_argument("--key", default=None, help="仅用于可复现测试的固定 key hex")
    gs.add_argument("--json", action="store_true")
    gs.set_defaults(func=cmd_game_start)

    gq = sub.add_parser("game-query", help="向差分挑战 oracle 查询一个明文")
    gq.add_argument("session")
    gq.add_argument("plaintext")
    gq.set_defaults(func=cmd_game_query)

    gsubmit = sub.add_parser("game-submit", help="提交输入/输出差分并做统计验证")
    gsubmit.add_argument("session")
    gsubmit.add_argument("--input-diff", required=True)
    gsubmit.add_argument("--output-diff", required=True)
    gsubmit.add_argument("--samples", type=int, default=None)
    gsubmit.add_argument("--seed", type=int, default=None)
    gsubmit.add_argument("--json", action="store_true")
    gsubmit.set_defaults(func=cmd_game_submit)

    gsk = sub.add_parser("game-submit-key", help="TKR 游戏：提交恢复的完整密钥")
    gsk.add_argument("session")
    gsk.add_argument("--key", required=True, help="完整密钥 hex")
    gsk.add_argument("--json", action="store_true")
    gsk.set_defaults(func=cmd_game_submit_key)

    gc = sub.add_parser("game-challenge", help="IND-CPA 游戏：提交两个等长消息")
    gc.add_argument("session")
    gc.add_argument("--m0", required=True)
    gc.add_argument("--m1", required=True)
    gc.set_defaults(func=cmd_game_challenge)

    gg = sub.add_parser("game-guess", help="IND-CPA 游戏：猜测 challenge 对应 m0/m1")
    gg.add_argument("session")
    gg.add_argument("--bit", type=int, choices=[0, 1], required=True)
    gg.set_defaults(func=cmd_game_guess)

    gr = sub.add_parser("game-replay", help="用新密钥重放差分提交 N 次")
    gr.add_argument("session")
    gr.add_argument("--trials", type=int, default=3)
    gr.set_defaults(func=cmd_game_replay)

    gctl = sub.add_parser("game-controller", help="前台运行本地游戏控制器")
    gctl.add_argument("--port", type=int, default=0)
    gctl.add_argument("--host", default="127.0.0.1")
    gctl.set_defaults(func=cmd_game_controller)

    gstop = sub.add_parser("game-controller-stop", help="停止自动启动的本地游戏控制器")
    gstop.set_defaults(func=cmd_game_controller_stop)

    gl = sub.add_parser("game-list", help="列出安全游戏会话")
    gl.add_argument("--status", default=None, choices=["open", "won", "lost"])
    gl.add_argument("--limit", type=int, default=20)
    gl.add_argument("--json", action="store_true")
    gl.set_defaults(func=cmd_game_list)

    gshow = sub.add_parser("game-show", help="查看差分挑战会话")
    gshow.add_argument("session")
    gshow.add_argument("--json", action="store_true")
    gshow.set_defaults(func=cmd_game_show)

    ab = sub.add_parser("agent-ablation", help="上下文/记忆/契约消融（真实 LLM，独立内存 DB）")
    ab.add_argument("--modes", default="baseline,dump,pack,pack_memory,pack_memory_contract",
                    help="逗号分隔模式")
    ab.add_argument("--tasks", default="", help="逗号分隔 task id；缺省跑 10 个任务")
    ab.add_argument("--repeat", type=int, default=1, help="每模式重复次数（1-5）")
    ab.add_argument("--max-tool-rounds", type=int, default=8)
    ab.add_argument("--max-tokens", type=int, default=80000)
    ab.add_argument("--max-seconds", type=float, default=240.0)
    ab.add_argument("--json", action="store_true")
    ab.add_argument("--out", default=None)
    ab.add_argument("--json-out", default=None)
    ab.set_defaults(func=cmd_agent_ablation)

    ctx = sub.add_parser("context", help="为 LLM 生成预算受限的研究上下文包")
    ctx.add_argument("--cipher", default=None)
    ctx.add_argument("--method", default=None)
    ctx.add_argument("--goal", default=None)
    ctx.add_argument("--budget", type=int, default=12000, help="字符预算")
    ctx.add_argument("--json", action="store_true")
    ctx.add_argument("--out", default=None, help="写入 Markdown")
    ctx.set_defaults(func=cmd_context)

    mem = sub.add_parser("memory", help="研究记忆：结果/教训/决策")
    mem.add_argument("--cipher", default=None)
    mem.add_argument("--method", default=None)
    mem.add_argument("--kind", choices=["result", "lesson", "decision", "gap", "claim"], default=None)
    mem.add_argument("--limit", type=int, default=30)
    mem.add_argument("--sync", action="store_true", help="先从实验/计划同步")
    mem.add_argument("--retire", type=int, default=None, help="归档一条记忆")
    mem.add_argument("--reason", default="")
    mem.add_argument("--json", action="store_true")
    mem.add_argument("--out", default=None, help="写入 Markdown")
    mem.set_defaults(func=cmd_memory)

    ms = sub.add_parser("memory-sync", help="从实验/计划提炼研究记忆")
    ms.add_argument("--limit", type=int, default=500)
    ms.set_defaults(func=cmd_memory_sync)

    cc = sub.add_parser("contract-check", help="检查实验的声明契约与证据覆盖")
    cc.add_argument("experiment", help="实验 id 或 slug")
    cc.add_argument("--record", action="store_true", help="写入 claim_contract_check 证据")
    cc.add_argument("--json", action="store_true")
    cc.add_argument("--out", default=None, help="写入 Markdown")
    cc.set_defaults(func=cmd_contract_check)

    ke = sub.add_parser("kb-extract", help="从论文摘要抽取攻击记录候选（不自动核验）")
    ke.add_argument("--paper", default=None, help="论文 slug 或标题片段")
    ke.add_argument("--query", default=None, help="按标题/摘要关键词筛选")
    ke.add_argument("--limit", type=int, default=5)
    ke.add_argument("--engine", choices=["auto", "llm", "heuristic"], default="auto")
    ke.add_argument("--apply", action="store_true", help="写入 kb/benchmarks/candidates.yaml")
    ke.add_argument("--out", default=None, help="写入 Markdown 报告")
    ke.add_argument("--timeout", type=float, default=120.0)
    ke.add_argument("--max-tokens", type=int, default=2500)
    ke.add_argument("--json", action="store_true")
    ke.set_defaults(func=cmd_kb_extract)

    kbr = sub.add_parser("kb-report", help="知识库字段完整性报告（维护视图）")
    kbr.add_argument("--json", action="store_true")
    kbr.add_argument("--out", default=None, help="写入 Markdown，例如 docs/kb-report.md")
    kbr.set_defaults(func=cmd_kb_report)

    ta = sub.add_parser("teacher-audit", help="按老师四子库要求做严格覆盖审计")
    ta.add_argument("--json", action="store_true")
    ta.add_argument("--out", default=None, help="写入 Markdown，例如 docs/teacher-kb-gaps.md")
    ta.set_defaults(func=cmd_teacher_audit)

    pg = sub.add_parser("platform-gaps", help="平台能力/方法覆盖/求解层缺口审计")
    pg.add_argument("--json", action="store_true")
    pg.add_argument("--out", default=None, help="写入 Markdown，例如 docs/platform-gaps.md")
    pg.set_defaults(func=cmd_platform_gaps)

    kc = sub.add_parser("kb-candidates", help="列出/审核待人工核验的攻击记录候选")
    kc.add_argument("--status", default=None, help="pending/promoted/rejected")
    kc.add_argument("--limit", type=int, default=50)
    kc.add_argument("--dedupe", action="store_true", help="标记已存在于 attacks 表的候选")
    kc.add_argument("--promote", default=None, metavar="ID", help="提升候选到 promoted.yaml（仍 verified=false）")
    kc.add_argument("--reject", default=None, metavar="ID", help="拒绝候选")
    kc.add_argument("--reason", default="", help="审核备注")
    kc.add_argument("--json", action="store_true")
    kc.set_defaults(func=cmd_kb_candidates)

    b = sub.add_parser("benchmarks", help="按算法/攻击类型查看最佳攻击基准")
    b.add_argument("--cipher", default=None)
    b.add_argument("--type", default=None, help="例如 differential / linear / cube / collision")
    b.add_argument("--verified", choices=["yes", "no"], default=None, help="只看已核验/待核验")
    b.add_argument("--limit", type=int, default=60)
    b.set_defaults(func=cmd_benchmarks)

    c = sub.add_parser("cipher", help="查看一个算法的结构化档案")
    c.add_argument("slug")
    c.set_defaults(func=cmd_cipher)

    ax = sub.add_parser("arx", help="SPECK ARX 差分轨迹 beam search（启发式）")
    ax.add_argument("--cipher", default="speck")
    ax.add_argument("--variant", default="SPECK32/64")
    ax.add_argument("--rounds", type=int, default=5)
    ax.add_argument("--beam", type=int, default=20)
    ax.add_argument("--candidates", type=int, default=80)
    ax.add_argument("--seed", type=int, default=0)
    ax.add_argument("--json", action="store_true")
    ax.set_defaults(func=cmd_arx)

    s = sub.add_parser("search", help="运行一次指定轮数的搜索")
    s.add_argument("--cipher", default="present")
    s.add_argument("--method", default="differential")
    s.add_argument("--rounds", type=int, required=True)
    s.add_argument("--objective", choices=["weight", "active"], default="weight")
    s.add_argument("--timeout", type=float, default=60.0)
    s.add_argument("--engine", default="auto", help="auto|sat|cpsat|smt|milp|scip|cbc|arx-dp-beam")
    s.add_argument("--input-diff", default=None, help="固定输入差分，十六进制；自动切 CP-SAT")
    s.add_argument("--output-diff", default=None, help="固定输出差分，十六进制；自动切 CP-SAT")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_search)

    ie = sub.add_parser("integral-eval", help="经验积分区分器评估（PRESENT/GIFT）")
    ie.add_argument("--cipher", default="present", choices=["present", "gift"])
    ie.add_argument("--rounds", type=int, default=7)
    ie.add_argument("--active-bits", default="0-15", help="活跃输入位，例如 0-15 或 0,1,2,3")
    ie.add_argument("--keys", type=int, default=2, help="随机密钥数")
    ie.add_argument("--bases", type=int, default=1, help="每个密钥的随机基值数")
    ie.add_argument("--seed", type=int, default=0)
    ie.add_argument("--max-active-bits", type=int, default=16)
    ie.add_argument("--timeout", type=float, default=120.0)
    ie.add_argument("--json", action="store_true")
    ie.set_defaults(func=cmd_integral_eval)

    ds = sub.add_parser("division-search", help="bit-based division property 积分搜索")
    ds.add_argument("--cipher", default="present", choices=["present", "gift", "rectangle"])
    ds.add_argument("--rounds", type=int, required=True)
    ds.add_argument("--active-bits", default="0-15", help="活跃输入位，例如 0-15")
    ds.add_argument("--bits", default=None, help="只检查这些输出位，例如 0-7；缺省检查全部 64 位")
    ds.add_argument("--timeout", type=float, default=30.0, help="每个输出位的求解预算")
    ds.add_argument("--workers", type=int, default=4)
    ds.add_argument("--json", action="store_true")
    ds.set_defaults(func=cmd_division_search)

    ic = sub.add_parser("impossible-check", help="证明给定差分不可能 / 搜索单比特不可能差分")
    ic.add_argument("--cipher", default="present", choices=["present", "gift", "rectangle"])
    ic.add_argument("--rounds", type=int, required=True)
    ic.add_argument("--input-diff", default=None, help="十六进制输入差分")
    ic.add_argument("--output-diff", default=None, help="十六进制输出差分")
    ic.add_argument("--search-single-bit", action="store_true", help="随机采样单比特端点对")
    ic.add_argument("--max-pairs", type=int, default=64)
    ic.add_argument("--seed", type=int, default=0)
    ic.add_argument("--timeout", type=float, default=30.0)
    ic.add_argument("--workers", type=int, default=4)
    ic.add_argument("--json", action="store_true")
    ic.set_defaults(func=cmd_impossible_check)

    dl = sub.add_parser("dl-search", help="SPN 差分-线性特征估计")
    dl.add_argument("--cipher", default="present", choices=["present", "gift", "rectangle"])
    dl.add_argument("--differential-rounds", type=int, required=True)
    dl.add_argument("--linear-rounds", type=int, required=True)
    dl.add_argument("--objective", choices=["weight", "active"], default="weight")
    dl.add_argument("--timeout", type=float, default=60.0)
    dl.add_argument("--workers", type=int, default=8)
    dl.add_argument("--out", default=None)
    dl.add_argument("--json", action="store_true")
    dl.set_defaults(func=cmd_dl_search)

    bs = sub.add_parser("boomerang-search", help="SPN boomerang 特征估计")
    bs.add_argument("--cipher", default="present", choices=["present", "gift", "rectangle"])
    bs.add_argument("--upper-rounds", type=int, required=True)
    bs.add_argument("--lower-rounds", type=int, required=True)
    bs.add_argument("--objective", choices=["weight", "active"], default="weight")
    bs.add_argument("--timeout", type=float, default=60.0)
    bs.add_argument("--workers", type=int, default=8)
    bs.add_argument("--out", default=None)
    bs.add_argument("--json", action="store_true")
    bs.set_defaults(func=cmd_boomerang_search)

    kr = sub.add_parser("key-recovery-plan", help="从 SPN 差分 trail 生成密钥恢复成本规划")
    kr.add_argument("--cipher", default="present", choices=["present", "gift", "rectangle"])
    kr.add_argument("--rounds", type=int, required=True)
    kr.add_argument("--recovery-rounds", type=int, default=1)
    kr.add_argument("--key-bits", type=int, default=80)
    kr.add_argument("--objective", choices=["weight", "active"], default="weight")
    kr.add_argument("--target-pairs", type=int, default=2)
    kr.add_argument("--timeout", type=float, default=60.0)
    kr.add_argument("--workers", type=int, default=8)
    kr.add_argument("--out", default=None)
    kr.add_argument("--json", action="store_true")
    kr.set_defaults(func=cmd_key_recovery_plan)

    hd = sub.add_parser("hash-diff", help="Hash 全摘要差分采样（MD5/SHA-1/SM3）")
    hd.add_argument("--algorithm", default="md5", choices=["md5", "sha1", "sm3"])
    hd.add_argument("--message", required=True, help="十六进制消息")
    hd.add_argument("--diff", required=True, help="十六进制 XOR 输入差")
    hd.add_argument("--samples", type=int, default=1000)
    hd.add_argument("--target", default=None, help="目标输出差（十六进制）")
    hd.add_argument("--seed", type=int, default=0)
    hd.add_argument("--json", action="store_true")
    hd.set_defaults(func=cmd_hash_diff)

    hm = sub.add_parser("hash-modify", help="MD5/SHA-1 单步消息修改")
    hm.add_argument("--algorithm", default="md5", choices=["md5", "sha1"])
    hm.add_argument("--block", required=True, help="64 字节块，十六进制")
    hm.add_argument("--step", type=int, required=True, help="MD5 0..63；SHA-1 0..79")
    hm.add_argument("--target-b", default=None, help="MD5 目标 b 状态，十六进制")
    hm.add_argument("--target-a", default=None, help="SHA-1 目标 a 状态，十六进制")
    hm.add_argument("--json", action="store_true")
    hm.set_defaults(func=cmd_hash_modify)

    cmp = sub.add_parser("compare", help="SAT 与 CP-SAT 交叉验证（PRESENT）")
    cmp.add_argument("--cipher", default="present")
    cmp.add_argument("--method", default="differential")
    cmp.add_argument("--max-rounds", type=int, default=4)
    cmp.add_argument("--objective", choices=["weight", "active"], default="weight")
    cmp.add_argument("--timeout", type=float, default=60.0)
    cmp.add_argument("--engines", default="sat,cpsat", help="逗号分隔：sat,cpsat,smt,milp")
    cmp.add_argument("--record", action="store_true", help="写入 experiment/报告/证据")
    cmp.add_argument("--json", action="store_true")
    cmp.set_defaults(func=cmd_compare)

    hl = sub.add_parser("hull", help="GIFT-64 差分/线性 trail 聚类下界估计")
    hl.add_argument("--cipher", default="gift")
    hl.add_argument("--method", choices=["differential", "linear"], default="differential")
    hl.add_argument("--rounds", type=int, default=4)
    hl.add_argument("--max-trails", type=int, default=5)
    hl.add_argument("--timeout", type=float, default=60.0)
    hl.add_argument("--workers", type=int, default=8)
    hl.add_argument("--same-weight", action="store_true",
                    help="枚举同权重多 trail（blocking clause），适用于 PRESENT/GIFT differential")
    hl.add_argument("--endpoint-attempts", type=int, default=1,
                    help="对多个最优端点做聚类扫描，取最小 gap（linear hull）")
    hl.add_argument("--record", action="store_true", help="写入 experiments 表并生成报告/证据")
    hl.add_argument("--json", action="store_true")
    hl.set_defaults(func=cmd_hull)

    r = sub.add_parser("research", help="运行一个完整的、写入数据库的研究实验")
    r.add_argument("--cipher", default="present")
    r.add_argument("--method", default="differential")
    r.add_argument("--max-rounds", type=int, default=4)
    r.add_argument("--objective", choices=["weight", "active"], default="weight")
    r.add_argument("--timeout", type=float, default=30.0)
    r.add_argument("--variant", default=None)
    r.add_argument("--name", default=None)
    r.add_argument("--engine", default="auto", help="auto|sat|cpsat|smt|milp|scip|cbc|arx-dp-beam")
    r.set_defaults(func=cmd_research)

    e = sub.add_parser("experiments", help="列出实验")
    e.add_argument("--limit", type=int, default=20)
    e.set_defaults(func=cmd_experiments)

    es = sub.add_parser("experiments-summary", help="按算法/方法汇总最佳实验")
    es.add_argument("--json", action="store_true")
    es.add_argument("--markdown", action="store_true", help="输出 Markdown 表格")
    es.add_argument("--out", default=None, help="把 Markdown 写入文件")
    es.set_defaults(func=cmd_experiments_summary)

    er = sub.add_parser("experiments-repair", help="把长时间 running 的实验标记为 abandoned")
    er.add_argument("--minutes", type=int, default=30)
    er.set_defaults(func=cmd_experiments_repair)

    e2 = sub.add_parser("experiment", help="查看实验详情")
    e2.add_argument("ident")
    e2.set_defaults(func=cmd_experiment)

    e3 = sub.add_parser("experiment-replay", help="按保存的配置重跑一次实验")
    e3.add_argument("ident")
    e3.set_defaults(func=cmd_experiment_replay)

    e4 = sub.add_parser("experiment-reproduce", help="重放并对比关键结果，记录复现证据")
    e4.add_argument("ident")
    e4.add_argument("--tolerance", type=float, default=1e-9)
    e4.add_argument("--strict", action="store_true", help="连 input/output trail 也必须完全一致")
    e4.set_defaults(func=cmd_experiment_reproduce)

    nv = sub.add_parser("novelty", help="检查实验结果与本地/在线文献的重复风险")
    nv.add_argument("ident")
    nv.add_argument("--since", default="2023-01-01")
    nv.add_argument("--limit", type=int, default=5)
    nv.set_defaults(func=cmd_novelty)

    nr = sub.add_parser("novelty-review", help="记录人工新颖性核对结论")
    nr.add_argument("ident")
    nr.add_argument("--risk", required=True,
                    choices=["high", "medium", "low", "covered", "unknown"])
    nr.add_argument("--note", required=True)
    nr.add_argument("--reviewer", default="manual")
    nr.set_defaults(func=cmd_novelty_review)

    rv = sub.add_parser("review", help="用固定 rubric 对实验做 LLM 审稿")
    rv.add_argument("ident")
    rv.add_argument("--timeout", type=float, default=180.0)
    rv.add_argument("--max-tokens", type=int, default=5000)
    rv.set_defaults(func=cmd_review)

    ver = sub.add_parser("verify", help="用测试向量校验参考实现")
    ver.add_argument("--json", action="store_true")
    ver.add_argument("--record", action="store_true", help="把每个算法的向量检查记录为 vector-verify 实验")
    ver.set_defaults(func=cmd_verify)

    pl = sub.add_parser("plans", help="列出 LLM/人工研究计划")
    pl.add_argument("--status", default=None)
    pl.add_argument("--limit", type=int, default=50)
    pl.add_argument("--json", action="store_true")
    pl.set_defaults(func=cmd_plans)

    cs = sub.add_parser("campaign-start", help="让 LLM 基于 KB 生成研究 campaign")
    cs.add_argument("--title", required=True)
    cs.add_argument("--goal", required=True)
    cs.add_argument("--steps", type=int, default=3)
    cs.add_argument("--timeout", type=float, default=180.0)
    cs.add_argument("--budget-tokens", type=int, default=12000)
    cs.set_defaults(func=cmd_campaign_start)

    cl = sub.add_parser("campaign-list", help="列出研究 campaign")
    cl.add_argument("--json", action="store_true")
    cl.set_defaults(func=cmd_campaign_list)

    csh = sub.add_parser("campaign-show", help="查看研究 campaign 状态")
    csh.add_argument("ident")
    csh.set_defaults(func=cmd_campaign_show)

    cr = sub.add_parser("campaign-run", help="执行 campaign 的下一步")
    cr.add_argument("ident")
    cr.add_argument("--steps", type=int, default=1)
    cr.add_argument("--autonomous", action="store_true", help="自动批准 campaign 计划（仍需显式开启）")
    cr.add_argument("--fill", action="store_true", help="needs_model 步骤自动 scaffold + plan-fill")
    cr.add_argument("--timeout", type=float, default=90.0)
    cr.add_argument("--max-tokens", type=int, default=12000)
    cr.set_defaults(func=cmd_campaign_run)

    cb = sub.add_parser("campaign-branch", help="让 LLM 生成 best-of-N 候选分支")
    cb.add_argument("ident")
    cb.add_argument("--branches", type=int, default=2)
    cb.add_argument("--parent", type=int, default=None, help="父计划 id；缺省用最近执行步骤")
    cb.add_argument("--timeout", type=float, default=120.0)
    cb.add_argument("--max-tokens", type=int, default=4000)
    cb.set_defaults(func=cmd_campaign_branch)

    ct = sub.add_parser("campaign-tree", help="查看 campaign 计划树/最佳叶子")
    ct.add_argument("ident")
    ct.add_argument("--json", action="store_true")
    ct.set_defaults(func=cmd_campaign_tree)

    co = sub.add_parser("campaign-observe", help="只读观察 campaign，不执行任何计划")
    co.add_argument("ident")
    co.add_argument("--timeout", type=float, default=120.0)
    co.add_argument("--max-tokens", type=int, default=4000)
    co.set_defaults(func=cmd_campaign_observe)

    pa = sub.add_parser("plan-add", help="人工添加一个结构化研究计划")
    pa.add_argument("--title", required=True)
    pa.add_argument("--spec", default=None, help='JSON，例如 {"type":"research","cipher":"gift","max_rounds":5,"engine":"cpsat"}')
    pa.add_argument("--spec-file", default=None, help="从 JSON 文件读取 spec（避免 PowerShell 引号问题）")
    pa.add_argument("--notes", default=None)
    pa.add_argument("--no-validate", action="store_true", help="跳过 spec 字段/范围检查")
    pa.set_defaults(func=cmd_plan_add)

    pra = sub.add_parser("plan-run-approved", help="批量执行已审批的计划")
    pra.add_argument("--limit", type=int, default=5)
    pra.add_argument("--timeout", type=float, default=60.0)
    pra.set_defaults(func=cmd_plan_run_approved)

    ps = sub.add_parser("plan-show", help="查看一个计划及证据")
    ps.add_argument("ident")
    ps.set_defaults(func=cmd_plan_show)

    pr = sub.add_parser("plan-run", help="执行一个 structured plan")
    pr.add_argument("ident")
    pr.add_argument("--timeout", type=float, default=60.0)
    pr.add_argument("--max-seconds", type=float, default=None,
                    help="整个计划的总耗时预算；默认不额外限制")
    pr.add_argument("--force", action="store_true", help="允许执行未经审批的 LLM 计划")
    pr.set_defaults(func=cmd_plan_run)

    pa2 = sub.add_parser("plan-approve", help="审批一个计划")
    pa2.add_argument("ident")
    pa2.set_defaults(func=cmd_plan_approve)

    pr2 = sub.add_parser("plan-reject", help="拒绝一个计划")
    pr2.add_argument("ident")
    pr2.add_argument("--reason", default="")
    pr2.set_defaults(func=cmd_plan_reject)

    ps2 = sub.add_parser("plan-scaffold", help="为 needs_model 计划生成 workspace 模型骨架")
    ps2.add_argument("ident")
    ps2.set_defaults(func=cmd_plan_scaffold)

    pf = sub.add_parser("plan-fill", help="让 DeepSeek 填写模型骨架，可选立即执行")
    pf.add_argument("ident")
    pf.add_argument("--run", action="store_true", help="填写后立即 plan-run 子计划")
    pf.add_argument("--attempts", type=int, default=1, help="生成/修复尝试次数")
    pf.add_argument("--max-seconds", type=float, default=900.0, help="整个填写+修复循环的总耗时预算")
    pf.add_argument("--max-tokens", type=int, default=0, help="累计 token 预算；0 表示不限制")
    pf.add_argument("--force", action="store_true", help="跳过 LLM 计划审批检查")
    pf.add_argument("--timeout", type=float, default=120.0)
    pf.set_defaults(func=cmd_plan_fill)

    ev = sub.add_parser("evidence", help="查看实验/计划的证据记录")
    ev.add_argument("--experiment", type=int, default=None)
    ev.add_argument("--plan", type=int, default=None)
    ev.add_argument("--limit", type=int, default=20)
    ev.set_defaults(func=cmd_evidence)

    ev2 = sub.add_parser("evidence-verify", help="校验证据文件 sha256 是否被修改")
    ev2.add_argument("ident", nargs="?", type=int)
    ev2.add_argument("--all", action="store_true", help="校验最近一批带文件的证据")
    ev2.add_argument("--limit", type=int, default=200)
    ev2.set_defaults(func=cmd_evidence_verify)

    ev3 = sub.add_parser("evidence-export", help="导出证据清单 JSON")
    ev3.add_argument("--out", default="data/exports/evidence-manifest.json")
    ev3.add_argument("--limit", type=int, default=1000)
    ev3.add_argument("--no-verify", action="store_true", help="不重新计算文件哈希")
    ev3.set_defaults(func=cmd_evidence_export)

    ev4 = sub.add_parser("evidence-sign", help="为证据记录生成/更新本地 HMAC 签名")
    ev4.add_argument("ident", nargs="?", type=int)
    ev4.add_argument("--all", action="store_true")
    ev4.add_argument("--limit", type=int, default=1000)
    ev4.set_defaults(func=cmd_evidence_sign)

    lm = sub.add_parser("llm", help="查看当前 LLM 提供商/模型，并可做连通性测试")
    lm.add_argument("--test", action="store_true", help="发一条最小 chat 请求验证 key/model")
    lm.set_defaults(func=cmd_llm)

    a = sub.add_parser("agent", help="运行工具调用型研究智能体")
    a.add_argument("--goal", default="对 PRESENT 运行 1..4 轮差分特征搜索，复核结果并写入实验库。")
    a.add_argument("--cipher", default="present")
    a.add_argument("--max-rounds", type=int, default=4)
    a.add_argument("--objective", choices=["weight", "active"], default="weight")
    a.add_argument("--timeout", type=float, default=30.0)
    a.add_argument("--offline", action="store_true")
    a.add_argument("--autonomous", action="store_true", help="使用内置自主研究目标")
    a.add_argument("--session", type=int, default=None, help="恢复已有 agent session id")
    a.add_argument("--max-tool-rounds", type=int, default=12)
    a.add_argument("--max-tokens", type=int, default=0, help="token 预算；0 表示不限制")
    a.add_argument("--max-seconds", type=float, default=0.0, help="时间预算；0 表示不限制")
    a.add_argument("--role", default=None, help="角色：lead/scout/theorist/experimenter/verifier/steward/critic/clean_room")
    a.add_argument("--skills", default="", help="额外技能名，逗号分隔（kb/skills）")
    a.add_argument("--max-concurrent-jobs", type=int, default=2, help="异步计算最大并发")
    a.set_defaults(func=cmd_agent)

    asess = sub.add_parser("agent-sessions", help="列出持久化 agent 会话")
    asess.add_argument("--status", default=None)
    asess.add_argument("--limit", type=int, default=30)
    asess.add_argument("--json", action="store_true")
    asess.set_defaults(func=cmd_agent_sessions)

    ashow = sub.add_parser("agent-show", help="查看 agent 会话消息/总结")
    ashow.add_argument("session", type=int)
    ashow.add_argument("--json", action="store_true")
    ashow.set_defaults(func=cmd_agent_show)

    acompact = sub.add_parser("agent-compact", help="压缩 agent 会话历史工具输出")
    acompact.add_argument("session", type=int)
    acompact.add_argument("--max-chars", type=int, default=500000)
    acompact.set_defaults(func=cmd_agent_compact)

    w = sub.add_parser("web", help="启动 Web 可视化与命令行一体化工作台（默认自动打开浏览器）")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    w.add_argument("--debug", action="store_true")
    w.add_argument("--no-browser", action="store_true", help="仅启动服务，不自动打开默认浏览器")
    w.set_defaults(func=cmd_web)

    ds = sub.add_parser("datasette", help="用 Datasette 只读探索 SQLite（需先安装 datasette）")
    ds.add_argument("--host", default="127.0.0.1")
    ds.add_argument("--port", type=int, default=8001)
    ds.set_defaults(func=cmd_datasette)

    sub.add_parser("mcp", help="启动 MCP stdio server（供 OpenCode/Codex 调用）").set_defaults(func=cmd_mcp)

    ex = sub.add_parser("export", help="导出攻击基准为 CSV（供 Excel/论文使用）")
    ex.add_argument("--out", default="data/exports/benchmarks.csv")
    ex.set_defaults(func=cmd_export)

    d = sub.add_parser("demo", help="一键演示：导入 + 校验 + 跑一个实验")
    d.add_argument("--max-rounds", type=int, default=4)
    d.add_argument("--timeout", type=float, default=30.0)
    d.set_defaults(func=cmd_demo)

    # --- Living memory (bounded shared memory files) ---
    lm = sub.add_parser("living-memory", aliases=["memory-files"],
                        help="查看/同步/追加有界活记忆（PRIMITIVES/SYMBOLIC_CARDS/GRAVEYARD/...）")
    lm.add_argument("--sync", action="store_true", help="从研究记忆/负结果/假设同步到活记忆")
    lm.add_argument("--append", default=None, help='追加一行，例如 "GRAVEYARD:[sm4:5轮hull] -> 仅1条trail"')
    lm.add_argument("--name", default=None, help="配合 --append 指定层名（若 --append 未带 NAME: 前缀）")
    lm.add_argument("--archive", default=None, metavar="NAME", help="把某层的正文移入 ARCHIVE_LOG 并重置")
    lm.add_argument("--contains", default=None, help="仅归档包含该子串的行")
    lm.add_argument("--json", action="store_true")
    lm.set_defaults(func=cmd_living_memory)

    # --- Full-text paper library + knowledge cards ---
    la = sub.add_parser("library-add", help="把本地 PDF/TXT/MD 归档到全文文献库（内容寻址+分页抽取）")
    la.add_argument("paths", nargs="+", help="PDF/TXT/MD 文件或目录")
    la.add_argument("--paper-slug", default=None, help="关联 kb 文献 slug")
    la.add_argument("--title", default=None)
    la.add_argument("--authors", default=None)
    la.add_argument("--year", type=int, default=None)
    la.add_argument("--venue", default=None)
    la.add_argument("--topic", default=None)
    la.add_argument("--source-url", default=None)
    la.add_argument("--ingest", action="store_true", help="归档后刷新论文数据库")
    la.set_defaults(func=cmd_library_add)

    ll = sub.add_parser("library-list", help="列出全文文献库论文")
    ll.add_argument("--limit", type=int, default=100)
    ll.add_argument("--json", action="store_true")
    ll.set_defaults(func=cmd_library_list)

    lse = sub.add_parser("library-search", help="在全文文献库中检索页面文本")
    lse.add_argument("query")
    lse.add_argument("--paper", default=None)
    lse.add_argument("--limit", type=int, default=8)
    lse.add_argument("--json", action="store_true")
    lse.set_defaults(func=cmd_library_search)

    lrd = sub.add_parser("library-read", help="按页阅读全文文献库论文")
    lrd.add_argument("paper", help="paper_id 前缀 / paper_slug / 标题片段")
    lrd.add_argument("--pages", default=None, help="页码，如 1,3-5；缺省全部（受 max-chars 截断）")
    lrd.add_argument("--max-chars", type=int, default=12000)
    lrd.add_argument("--json", action="store_true")
    lrd.set_defaults(func=cmd_library_read)

    lca = sub.add_parser("library-card-add", help="为全文库论文创建知识卡（默认 pending，需审核）")
    lca.add_argument("paper")
    lca.add_argument("--title", required=True)
    lca.add_argument("--body", default="")
    lca.add_argument("--body-file", default=None)
    lca.add_argument("--pages", default="")
    lca.add_argument("--created-by", default="human")
    lca.add_argument("--approve", action="store_true", help="人工创建时可直接批准")
    lca.set_defaults(func=cmd_library_card_add)

    lcauto = sub.add_parser("library-card-auto", help="从第 1 页自动生成待审“摘要摘录”卡片（pending，不自动批准）")
    lcauto.add_argument("paper", nargs="?", default=None)
    lcauto.add_argument("--all", action="store_true", help="为所有已归档论文生成")
    lcauto.set_defaults(func=cmd_library_card_auto)

    lcr = sub.add_parser("library-card-review", help="审核知识卡：--approve 批准 / 缺省拒绝 / --withdraw 撤回")
    lcr.add_argument("card_id")
    lcr.add_argument("--approve", action="store_true")
    lcr.add_argument("--withdraw", action="store_true")
    lcr.add_argument("--reviewer", default="human")
    lcr.add_argument("--note", default="")
    lcr.set_defaults(func=cmd_library_card_review)

    lcs = sub.add_parser("library-cards", help="列出知识卡（最新版本）")
    lcs.add_argument("--status", default=None, help="pending/approved/rejected/withdrawn")
    lcs.add_argument("--paper", default=None)
    lcs.add_argument("--limit", type=int, default=50)
    lcs.add_argument("--json", action="store_true")
    lcs.set_defaults(func=cmd_library_cards)

    # --- Async compute jobs ---
    csub = sub.add_parser("compute-submit", help="提交异步长程 Python 计算作业")
    csub.add_argument("--code", default=None)
    csub.add_argument("--file", default=None)
    csub.add_argument("--arg", action="append", default=None, help="传给脚本的参数，可重复")
    csub.add_argument("--label", default=None)
    csub.add_argument("--timeout", type=float, default=600.0)
    csub.add_argument("--max-concurrent", type=int, default=2)
    csub.add_argument("--wait", type=float, default=0.0, help="等待完成的最大秒数；0 表示立即返回")
    csub.set_defaults(func=cmd_compute_submit)

    clist = sub.add_parser("compute-list", help="列出异步计算作业")
    clist.add_argument("--status", default=None)
    clist.add_argument("--limit", type=int, default=20)
    clist.add_argument("--json", action="store_true")
    clist.set_defaults(func=cmd_compute_list)

    cshow = sub.add_parser("compute-show", help="查看异步计算作业状态/输出")
    cshow.add_argument("job_id")
    cshow.add_argument("--output", default=None, help="读取 stdout/stderr/result/outputs 文件名")
    cshow.set_defaults(func=cmd_compute_show)

    ccancel = sub.add_parser("compute-cancel", help="取消异步计算作业（终止进程树）")
    ccancel.add_argument("job_id")
    ccancel.set_defaults(func=cmd_compute_cancel)

    cwait = sub.add_parser("compute-wait", help="等待异步计算作业完成")
    cwait.add_argument("job_id")
    cwait.add_argument("--timeout", type=float, default=120.0)
    cwait.set_defaults(func=cmd_compute_wait)

    # --- Roles / skills / team ---
    rl = sub.add_parser("roles", help="列出多智能体角色、隔离模式、技能与工具边界")
    rl.add_argument("--json", action="store_true")
    rl.set_defaults(func=cmd_roles)

    skl = sub.add_parser("skills", help="列出 kb/skills 下的技能包")
    skl.add_argument("--json", action="store_true")
    skl.set_defaults(func=cmd_skills)

    sks = sub.add_parser("skill-show", help="查看一个技能包全文")
    sks.add_argument("name")
    sks.add_argument("--json", action="store_true")
    sks.set_defaults(func=cmd_skill_show)

    tm = sub.add_parser("team", help="运行多角色研究团队（scout→theorist→experimenter→verifier→steward）")
    tm.add_argument("--goal", required=True)
    tm.add_argument("--roles", default=None, help="逗号分隔角色序列；缺省 scout,theorist,experimenter,verifier,steward")
    tm.add_argument("--cipher", default=None)
    tm.add_argument("--method", default=None)
    tm.add_argument("--max-tool-rounds", type=int, default=6)
    tm.add_argument("--max-tokens", type=int, default=0)
    tm.add_argument("--max-seconds-per-role", type=float, default=240.0)
    tm.add_argument("--total-seconds", type=float, default=0.0)
    tm.add_argument("--out", default=None)
    tm.add_argument("--json", action="store_true")
    tm.set_defaults(func=cmd_team)

    tmr = sub.add_parser("team-runs", help="列出团队运行记录")
    tmr.add_argument("--limit", type=int, default=20)
    tmr.add_argument("--json", action="store_true")
    tmr.set_defaults(func=cmd_team_runs)

    tms = sub.add_parser("team-show", help="查看一次团队运行步骤/交接/黑板")
    tms.add_argument("ident")
    tms.add_argument("--json", action="store_true")
    tms.set_defaults(func=cmd_team_show)

    tmres = sub.add_parser("team-resume", help="从检查点恢复暂停/中断的团队运行")
    tmres.add_argument("ident")
    tmres.add_argument("--max-tool-rounds", type=int, default=None)
    tmres.add_argument("--max-seconds-per-role", type=float, default=None)
    tmres.add_argument("--json", action="store_true")
    tmres.set_defaults(func=cmd_team_resume)

    rp = sub.add_parser("repro-paper", help="列出或实时执行/独立复核全部 602 篇论文复现实验")
    rp.add_argument("paper", nargs="?", default=None, help="论文 slug 或 skill 名称")
    rp.add_argument("--list", action="store_true", help="列出所有已注册可运行复现")
    rp.add_argument("--category", default=None, help="按子方向过滤（如 A/D/1.2-I）")
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_repro_paper)

    bb = sub.add_parser("blind-bench", help="运行 CryptanalysisBench 风格 5 项隔离盲测发现基准")
    bb.add_argument("--seed", type=int, default=2026)
    bb.add_argument("--timeout", type=float, default=20.0)
    bb.add_argument("--json", action="store_true")
    bb.set_defaults(func=cmd_blind_bench)

    ss = sub.add_parser("semantic-search", help="跨语种混合语义 + FTS5 知识库检索")
    ss.add_argument("query", help="中英文或混合密码学概念查询")
    ss.add_argument("--kind", default=None, help="可选类型过滤：cipher/paper/method_card/skill/standard/code_template")
    ss.add_argument("--limit", type=int, default=12)
    ss.add_argument("--json", action="store_true")
    ss.set_defaults(func=cmd_semantic_search)

    em = sub.add_parser("export-model", help="从 CipherDAG 导出 DIMACS CNF / SMT-LIB2 / CPLEX LP / MiniZinc 模型")
    em.add_argument("preset", help="26 个预设之一：present/gift/skinny/midori/led/prince/princev2/rectangle/mantis/qarma64/qarmav2/craft/noekeon/serpent/gift-cofb/photon/spongent/klein/speck32/simon32/simeck32/alzette/tea/xtea/lblock-feistel/twine-feistel")
    em.add_argument("--rounds", type=int, default=2)
    em.add_argument("--out-dir", default=None, help="可选输出目录以写入 .cnf/.smt2/.lp/.mzn 文件")
    em.add_argument("--no-verify", action="store_true")
    em.add_argument("--json", action="store_true")
    em.set_defaults(func=cmd_export_model)

    ev = sub.add_parser("evolve-distinguisher", help="运行 AlphaEvolve/EvoCrypto 风格进化差分-线性区分器搜索")
    ev.add_argument("cipher", default="speck32")
    ev.add_argument("--rounds", type=int, default=3)
    ev.add_argument("--population", type=int, default=12)
    ev.add_argument("--generations", type=int, default=4)
    ev.add_argument("--eval-samples", type=int, default=256)
    ev.add_argument("--heldout-samples", type=int, default=2048)
    ev.add_argument("--seed", type=int, default=42)
    ev.add_argument("--json", action="store_true")
    ev.set_defaults(func=cmd_evolve_distinguisher)

    ask_p = sub.add_parser("ask", help="✨ 一句话自然语言自主密码分析副驾（自动规划、求解并核验；无参数进入交互模式）")
    ask_p.add_argument("prompt", nargs="*", help="自然语言研究需求（省略则进入交互式多轮副驾）")
    ask_p.add_argument("--mode", choices=["auto", "local", "llm"], default="auto", help="auto=优先LLM并离线无缝回退；local=本地自主引擎；llm=强制LLM")
    ask_p.add_argument("--plan-only", action="store_true", help="仅预览自主规划步骤，不立即执行")
    ask_p.add_argument("--max-tool-rounds", type=int, default=10)
    ask_p.add_argument("--json", action="store_true")
    ask_p.set_defaults(func=cmd_ask)

    qs_p = sub.add_parser("quickstart", help="🚀 30 秒快速上手指南与平台实时能力总览")
    qs_p.add_argument("--json", action="store_true")
    qs_p.set_defaults(func=cmd_quickstart)

    br_p = sub.add_parser("blind-review", help="🛡️ 不可变首稿独立盲审（list/brief/reconcile）")
    br_p.add_argument("action", choices=["list", "brief", "reconcile"], default="list", nargs="?")
    br_p.add_argument("--id", type=int, default=None)
    br_p.add_argument("--note", default="")
    br_p.add_argument("--json", action="store_true")
    br_p.set_defaults(func=cmd_blind_review)

    fr_p = sub.add_parser("attack-frontier", help="📊 查看全库已注册算法或指定算法的最新已知最佳攻击复杂度前沿与论文出处")
    fr_p.add_argument("cipher", nargs="?", default=None, help="可选算法 slug（省略则列出全库全部算法）")
    fr_p.add_argument("--json", action="store_true")
    fr_p.set_defaults(func=cmd_attack_frontier)

    ms_p = sub.add_parser("mission", help="🔭 长程自主探索循环（start/step/status/list/stop）")
    ms_p.add_argument("action", choices=["list", "start", "step", "status", "stop"], default="list", nargs="?")
    ms_p.add_argument("id", nargs="?", type=int, default=None, help="任务 ID（用于 step/status/stop）")
    ms_p.add_argument("--cipher", default=None)
    ms_p.add_argument("--goal", default=None)
    ms_p.add_argument("--direction", default="auto")
    ms_p.add_argument("--max-iterations", type=int, default=20)
    ms_p.add_argument("--steps", type=int, default=3)
    ms_p.add_argument("--stop-on-discovery", action="store_true")
    ms_p.add_argument("--background", action="store_true")
    ms_p.add_argument("--json", action="store_true")
    ms_p.set_defaults(func=cmd_mission)

    sh_p = sub.add_parser("spn-hull", help="🕸️ 通用 SPN 差分壳 / 线性壳多轨迹聚类估计（支持全部 20 个统一 SPN）")
    sh_p.add_argument("cipher", help="SPN 算法名（如 present/gift/skinny/princev2/klein/qarmav2/joltik）")
    sh_p.add_argument("--rounds", type=int, default=2)
    sh_p.add_argument("--linear", action="store_true", help="计算线性壳 ELP 而非差分壳")
    sh_p.add_argument("--max-trails", type=int, default=12)
    sh_p.add_argument("--timeout", type=float, default=20.0)
    sh_p.add_argument("--json", action="store_true")
    sh_p.set_defaults(func=cmd_spn_hull)

    rb_p = sub.add_parser("rebound", help="🔁 自动化 Rebound / Super-Sbox 回弹分析与 2 轮具体入站状态对求解")
    rb_p.add_argument("cipher", help="SPN 算法名（如 skinny/led/midori/princev2/klein/photon）")
    rb_p.add_argument("--inbound", type=int, default=2)
    rb_p.add_argument("--out-fwd", type=int, default=2)
    rb_p.add_argument("--out-bwd", type=int, default=2)
    rb_p.add_argument("--seed", type=int, default=42)
    rb_p.add_argument("--json", action="store_true")
    rb_p.set_defaults(func=cmd_rebound)

    mt_p = sub.add_parser("mitm-dag", help="🤝 基于 CipherDAG 的自动化中间相遇 (MitM) 双向匹配与复杂度分析")
    mt_p.add_argument("preset", help="40 个 CipherDAG 预设之一")
    mt_p.add_argument("--rounds", type=int, default=3)
    mt_p.add_argument("--key-bits", type=int, default=128)
    mt_p.add_argument("--timeout", type=float, default=15.0)
    mt_p.add_argument("--json", action="store_true")
    mt_p.set_defaults(func=cmd_mitm_dag)

    ev2_p = sub.add_parser("empirical-verify", help="🎲 新鲜随机密钥区分器实测统计校准（差分 / 差分-线性 / 回旋镖四元组）")
    ev2_p.add_argument("cipher", help="20 个统一 SPN 或 speck32 / simon32")
    ev2_p.add_argument("--mode", choices=["diff", "dl", "boomerang"], default="diff")
    ev2_p.add_argument("--rounds", type=int, default=2)
    ev2_p.add_argument("--in-diff", default="0xf", help="十六进制输入差分 / alpha")
    ev2_p.add_argument("--out-diff", default="0x1", help="十六进制输出差分 / mask / delta")
    ev2_p.add_argument("--samples", type=int, default=4096)
    ev2_p.add_argument("--seed", type=int, default=42)
    ev2_p.add_argument("--json", action="store_true")
    ev2_p.set_defaults(func=cmd_empirical_verify)

    s8_p = sub.add_parser("audit-sboxes-8bit", help="🔬 21 个真实 8-bit S 盒 FWHT + Möbius ANF 全量密码学指标审计")
    s8_p.add_argument("--name", default=None, help="可选指定单个 8-bit S 盒（如 aes/sm4/skinny8/khazad/rc2_pi/md2_pi）")
    s8_p.add_argument("--json", action="store_true")
    s8_p.set_defaults(func=cmd_audit_sboxes_8bit)

    dp_p = sub.add_parser("dag-prove", help="🛡️ 基于 CipherDAG 的完备 CP-SAT 形式化不可能差分 / 零相关证明")
    dp_p.add_argument("preset", help="40 个 CipherDAG 预设之一")
    dp_p.add_argument("--mode", choices=["impossible", "zero-correlation"], default="impossible")
    dp_p.add_argument("--rounds", type=int, default=2)
    dp_p.add_argument("--in-hex", default="0x1", help="首输入字十六进制值")
    dp_p.add_argument("--out-hex", default="0x1", help="首输出字十六进制值")
    dp_p.add_argument("--timeout", type=float, default=15.0)
    dp_p.add_argument("--json", action="store_true")
    dp_p.set_defaults(func=cmd_dag_prove)

    wt_p = sub.add_parser("wide-trail", help="📐 宽轨迹扩散层精确分支数 / GF(2^m) MDS 验证与 CP-SAT 活跃 S 盒下界证明（11 种扩散矩阵）")
    wt_p.add_argument("--slug", default=None, help="可选扩散层标识（aes/led/klein/midori/prince/skinny/photon/groestl/whirlpool/khazad/aria），省略则审计全部 11 种")
    wt_p.add_argument("--rounds", type=int, default=4)
    wt_p.add_argument("--timeout", type=float, default=10.0)
    wt_p.add_argument("--json", action="store_true")
    wt_p.set_defaults(func=cmd_wide_trail)

    cc_p = sub.add_parser("cond-cube", help="🧊 条件立方分析（Ascon 3r/4r 对角条件坍缩 / Trivium 缩减轮超多项式 BLR 检验）")
    cc_p.add_argument("cipher", choices=["ascon", "trivium"], default="ascon", nargs="?")
    cc_p.add_argument("--rounds", type=int, default=None, help="Ascon 默认 3（支持 2..4）；Trivium 默认 288")
    cc_p.add_argument("--cube-dim", type=int, default=4)
    cc_p.add_argument("--seed", type=int, default=42)
    cc_p.add_argument("--json", action="store_true")
    cc_p.set_defaults(func=cmd_cond_cube)

    phy_p = sub.add_parser("dfa-cpa", help="⚡ AES-128 物理密码分析实测（Piret-Quisquater DFA / 汉明重量 CPA / CHES 2018 SIFA）")
    phy_p.add_argument("--mode", choices=["suite", "dfa", "cpa", "sifa"], default="suite")
    phy_p.add_argument("--traces", type=int, default=120, help="CPA 功耗曲线条数")
    phy_p.add_argument("--noise", type=float, default=1.2, help="CPA 高斯噪声标准差")
    phy_p.add_argument("--seed", type=int, default=42)
    phy_p.add_argument("--json", action="store_true")
    phy_p.set_defaults(func=cmd_dfa_cpa)

    qe_p = sub.add_parser("quantum-eval", help="⚛️ 后量子对称密码资源评估（13 原语 Grover+NIST MAXDEPTH / BHT vs CNS / Simon Q2）")
    qe_p.add_argument("--mode", choices=["portfolio", "grover", "collision", "simon"], default="portfolio")
    qe_p.add_argument("--cipher", default="aes-128", help="Grover 评估原语（如 aes-128/aes-256/sm4/chacha20/ascon-128/saturnin-256/sha256）")
    qe_p.add_argument("--digest-bits", type=int, default=256)
    qe_p.add_argument("--construction", choices=["even-mansour", "fx", "feistel-3r", "cbc-mac"], default="even-mansour")
    qe_p.add_argument("--json", action="store_true")
    qe_p.set_defaults(func=cmd_quantum_eval)

    hc_p = sub.add_parser("hash-collision", help="💥 哈希模差分/多步消息修改/中立比特/可扩展第二原像与钻石放牧实战")
    hc_p.add_argument("--mode", choices=["suite", "md4_multistep", "sha256_neutral", "expandable_preimage", "diamond_herding"], default="suite")
    hc_p.add_argument("--seed", type=int, default=42)
    hc_p.add_argument("--json", action="store_true")
    hc_p.set_defaults(func=cmd_hash_collision)

    nd_p = sub.add_parser("neural-dist", help="🧠 Gohr 纯 Python 神经差分区分器训练、新鲜密钥验证、阴性对照与密钥恢复")
    nd_p.add_argument("cipher", choices=["speck32", "simon32"], default="speck32", nargs="?")
    nd_p.add_argument("--rounds", type=int, default=5)
    nd_p.add_argument("--train-samples", type=int, default=1200)
    nd_p.add_argument("--test-samples", type=int, default=800)
    nd_p.add_argument("--seed", type=int, default=42)
    nd_p.add_argument("--json", action="store_true")
    nd_p.set_defaults(func=cmd_neural_dist)

    ao_p = sub.add_parser("alg-ao", help="🧮 Courtois-Meier 布尔代数免疫度/LFSR 恢复与 AO/ZK CICO 素域求解及 FreeLunch 矩阵")
    ao_p.add_argument("--mode", choices=["both", "courtois_meier", "ao_cico"], default="both")
    ao_p.add_argument("--lfsr-len", type=int, default=16)
    ao_p.add_argument("--seed", type=int, default=42)
    ao_p.add_argument("--json", action="store_true")
    ao_p.set_defaults(func=cmd_alg_ao)

    tk_p = sub.add_parser("tweakey", help="🔑 9 大可调分组密码 SK vs TK1/TK2/TK3 相关调柄密钥 CP-SAT 活跃 S 盒证明")
    tk_p.add_argument("cipher", nargs="?", default="", help="可选算法名 (deoxys/skinny/joltik/kiasu/mantis/qarma64/qarmav2/craft/forkskinny)；留空则全量 9 算法对比")
    tk_p.add_argument("--rounds", type=int, default=5)
    tk_p.add_argument("--models", default="", help="可选逗号分隔模型，如 sk,tk1,tk2,tk3")
    tk_p.add_argument("--timeout", type=float, default=10.0)
    tk_p.add_argument("--json", action="store_true")
    tk_p.set_defaults(func=cmd_tweakey)

    bib_p = sub.add_parser("export-bibtex", help="📚 导出全知识库结构化文献为标准 LaTeX BibTeX (.bib)")
    bib_p.add_argument("--out", default="docs/bibliography.bib")
    bib_p.add_argument("--cipher", default="")
    bib_p.add_argument("--query", default="")
    bib_p.add_argument("--json", action="store_true")
    bib_p.set_defaults(func=cmd_export_bibtex)

    arx_p = sub.add_parser("arx-dl", help="⚡ ARX Lipmaa-Moriai/Wallén 模加概率、全位差分-线性扫描与 Feistel 中间相遇证明")
    arx_p.add_argument("cipher", nargs="?", default="", help="可选算法名 (speck32/simon32/simeck32/alzette/tea/xtea/chaskey/chacha20)；留空则全量 8 算法 + 模加 + Feistel 审计")
    arx_p.add_argument("--rounds", type=int, default=0)
    arx_p.add_argument("--samples", type=int, default=2048)
    arx_p.add_argument("--seed", type=int, default=42)
    arx_p.add_argument("--json", action="store_true")
    arx_p.set_defaults(func=cmd_arx_dl)

    conn_p = sub.add_parser("connectivity", help="🔗 全 54 个真实密码 S 盒精确 BCT / FBCT / DLCT 连通表与 SPN 比特可分性审计")
    conn_p.add_argument("--cipher", default="", help="可选过滤特定算法 S 盒名称")
    conn_p.add_argument("--bits", choices=["4", "8", "all"], default="all")
    conn_p.add_argument("--division", action="store_true", help="同时运行 PRESENT/GIFT/RECTANGLE 比特级可分性 CP-SAT 积分证明")
    conn_p.add_argument("--json", action="store_true")
    conn_p.set_defaults(func=cmd_connectivity)

    iz_p = sub.add_parser("impossible-zc", help="🔒 全 14 种 SPN/GFN 截断不可能差分与零相关线性形式化证明（CP-SAT + 5 符号 U-Method）")
    iz_p.add_argument("--cipher", default="", help="可选算法名 (aes/skinny/midori/craft/qarma64/clefia/lblock/twine/lilliput/warp 等)")
    iz_p.add_argument("--rounds", type=int, default=0)
    iz_p.add_argument("--mode", choices=["impossible", "zc"], default="impossible")
    iz_p.add_argument("--json", action="store_true")
    iz_p.set_defaults(func=cmd_impossible_zc)

    inv_p = sub.add_parser("invariant", help="🧬 非线性不变量与不变子空间/子空间轨迹自动证明（32×4b S盒 / MIDORI-64 16r / PRINTcipher-48 48r / AES-128）")
    inv_p.add_argument("--mode", choices=["all", "sbox4", "midori", "printcipher", "aes"], default="all")
    inv_p.add_argument("--samples", type=int, default=500)
    inv_p.add_argument("--json", action="store_true")
    inv_p.set_defaults(func=cmd_invariant)

    srx_p = sub.add_parser("slide-rx", help="⚡ 滑动攻击、等价/反射密钥对称性、BCD 高阶代数次数与精确 RX 差分自动证明")
    srx_p.add_argument("--mode", choices=["all", "slide", "symmetry", "bcd", "rx"], default="all")
    srx_p.add_argument("--json", action="store_true")
    srx_p.set_defaults(func=cmd_slide_rx)

    ml_p = sub.add_parser("mode-lab", help="🛡️ 工作模式与 AEAD/哈希安全攻防实验室（CBC 填充预言机 / GCM Forbidden / CBC-MAC / OCB2 / CTR 可塑性 / SHA-256 长度扩展）")
    ml_p.add_argument("--mode", choices=["all", "cbc_padding", "gcm_forbidden", "cbcmac_splice", "ocb2_forgery", "ctr_malleability", "length_extension"], default="all")
    ml_p.add_argument("--json", action="store_true")
    ml_p.set_defaults(func=cmd_mode_lab)

    kba_p = sub.add_parser("kb-audit", help="🔍 17 维度知识库真实性、去重、摘要/期刊卫生、全图谱零孤立与标准时效性自动核查")
    kba_p.add_argument("--json", action="store_true")
    kba_p.set_defaults(func=cmd_kb_audit)

    fpe_p = sub.add_parser("fpe-lab", help="💳 格式保留加密（FPE）与小域密码分析实验室（FF3 滑动漏洞 vs FF1 / 小域 Feistel / Swap-or-Not & Cycle-Walking / SP 800-38G Rev.1）")
    fpe_p.add_argument("--mode", choices=["all", "ff3_slide_vs_ff1", "small_domain_feistel", "swap_or_not_cycle_walk", "ff1_sp80038gr1_audit"], default="all")
    fpe_p.add_argument("--json", action="store_true")
    fpe_p.set_defaults(func=cmd_fpe_lab)

    spg_p = sub.add_parser("sponge-lab", help="🧽 海绵、置换与 ZK/AO 哈希密码分析实验室（15 路域分离 / χ 立方与线性结构 / 特征 p 积分 & 7 大 ZK 矩阵 / 经典与量子界）")
    spg_p.add_argument("--mode", choices=["all", "sponge_domain_separation", "chi_cube_and_linear_structure", "char_p_integral_zk_matrix", "sponge_generic_quantum_bounds"], default="all")
    spg_p.add_argument("--json", action="store_true")
    spg_p.set_defaults(func=cmd_sponge_lab)

    tk_p = sub.add_parser("telecom-kdf-lab", help="📡 3GPP 通信完整性、KDF/HMAC 等价与历史/宽分组模式实验室（KASUMI-f9/UIA2/EIA3 重放伪造 / PCBC·IGE·CTS·Sweet32 / HMAC 超长密钥等价 vs KMAC / XXTEA·Rijndael-256·Threefish-1024）")
    tk_p.add_argument("--mode", choices=["all", "telecom_mac_trilogy", "legacy_mode_flaws", "hmac_kdf_equivalence", "wide_block_and_xxtea"], default="all")
    tk_p.add_argument("--json", action="store_true")
    tk_p.set_defaults(func=cmd_telecom_kdf_lab)

    ql_p = sub.add_parser("quantum-lab", help="⚛️ 量子电路 T-深度、Simon Q2 周期恢复与跨 13 家族 SAC 雪崩实验室（16 算法 NIST PQ 深度 / Even-Mansour·Feistel·CBC-MAC Q2 / 13 家族 SAC / GOST·SM4-SIV·OCB3）")
    ql_p.add_argument("--mode", choices=["all", "grover_tdepth_nist_matrix", "simon_q2_period_recovery", "cross_family_avalanche_sac", "gost_sm4_blake2_mode_audit"], default="all")
    ql_p.add_argument("--json", action="store_true")
    ql_p.set_defaults(func=cmd_quantum_lab)

    ml_p = sub.add_parser("masking-lab", help="🛡️ 硬件掩码探针安全、S 盒乘法复杂度与故障对策攻防实验室（1/2 阶 DOM·ISW 穷举 / 16 S 盒 AND 深度 / DFA vs SIFA / Wave-14 PQ256）")
    ml_p.add_argument("--mode", choices=["all", "boolean_isw_dom_probing_prover", "sbox_multiplicative_complexity_matrix", "fault_countermeasure_dfa_vs_sifa", "wave14_finalist_pq256_parity"], default="all")
    ml_p.add_argument("--json", action="store_true")
    ml_p.set_defaults(func=cmd_masking_lab)

    cl_p = sub.add_parser("committing-lab", help="🔐 密钥承诺（Invisible Salamanders）、全盘 XTS 篡改与 RFC 3394 密钥封装攻防实验室（AES-GCM GF(2^128) 双密钥碰撞 vs CTX/Ascon / XTS 块剪贴 / AES-KW·SM4-KW AIV / Wave-15 350 算法）")
    cl_p.add_argument("--mode", choices=["all", "aead_invisible_salamanders_committing_lab", "xts_malleability_and_tweak_isolation_lab", "rfc3394_key_wrap_integrity_lab", "wave15_350cipher_pq_gost_parity"], default="all")
    cl_p.add_argument("--json", action="store_true")
    cl_p.set_defaults(func=cmd_committing_lab)

    kr_p = sub.add_parser("key-recovery", help="🔑 端到端自动化密钥恢复缝合与联合 CP-SAT 寻优实验室（24 密码：4-bit/8-bit SPN · ARX · GFN · 差分/线性壳 FFT/DL · Joint CP-SAT）")
    kr_p.add_argument("--mode", choices=["all", "spn_matrix", "diffusion_comparison", "boundary_gate", "tweakable_stitch", "cross_family", "linear_dl_modes", "joint_cpsat"], default="all")
    kr_p.add_argument("--cipher", default=None, help="可选单算法缝合（支持 24 算法：present/gift/aes/sm4/camellia/aria/speck/simon/lea/cham/lblock/twine/warp/clefia 等）")
    kr_p.add_argument("--attack-mode", choices=["differential", "linear_hull", "differential_linear"], default="differential")
    kr_p.add_argument("--joint", action="store_true", help="使用 ToSC 级联合目标 CP-SAT 求解器同时优化区分器概率与外围猜测子密钥")
    kr_p.add_argument("--dist-rounds", type=int, default=None)
    kr_p.add_argument("--r-in", type=int, default=1)
    kr_p.add_argument("--r-out", type=int, default=1)
    kr_p.add_argument("--tikz-out", default=None, help="将 ToSC 级 LaTeX TikZ 状态传播图导出至文件")
    kr_p.add_argument("--svg-out", default=None, help="将矢量 SVG 状态传播图导出至文件")
    kr_p.add_argument("--json", action="store_true")
    kr_p.set_defaults(func=cmd_key_recovery)

    zk_p = sub.add_parser("zk-algebraic", help="🧮 ZK/FHE 素域 (F_p) 代数次数、CICO 求根与 Hilbert/Macaulay Gröbner F4 复杂度实验室")
    zk_p.add_argument("--mode", choices=["all", "interpolation", "groebner", "live_cico", "security_matrix"], default="all")
    zk_p.add_argument("--json", action="store_true")
    zk_p.set_defaults(func=cmd_zk_algebraic)

    ev_p = sub.add_parser("eval-suite", help="📊 运行 SymAgent-Eval-40 智能体 8 维 40 题消融评测基准（支持离线确定性 & --live-llm 真实 DeepSeek API 消融）")
    ev_p.add_argument("--record-db", action="store_true", help="将 3 组消融实验落库至 SQLite experiments/runs 表")
    ev_p.add_argument("--export", action="store_true", help="导出 docs/symagent_eval_ablation.md 与 data/symagent_eval_ablation.json")
    ev_p.add_argument("--live-llm", action="store_true", help="调用真实配置的 LLM（如 DeepSeek V3/R1）运行 Config A/B/C 实时消融评测并统计 KV 缓存命中与费用")
    ev_p.add_argument("--model", default=None, help="覆盖 live-llm 模型名（如 deepseek-chat / deepseek-reasoner）")
    ev_p.add_argument("--limit", type=int, default=8, help="live-llm 模式评测题数上限（1..12，默认 8）")
    ev_p.add_argument("--json", action="store_true")
    ev_p.set_defaults(func=cmd_eval_suite)

    tp_p = sub.add_parser("export-thesis-pack", help="📦 一键导出论文/毕设实验附录压缩包（LaTeX booktabs 表格 + SVG/TikZ 图表 + 1,050 BibTeX + 20 基准 JSON/MD + SHA-256 清单）")
    tp_p.add_argument("--out", default="data/reports/symagent_thesis_pack.zip", help="输出 ZIP 路径")
    tp_p.add_argument("--json", action="store_true")
    tp_p.set_defaults(func=cmd_export_thesis_pack)

    ac_p = sub.add_parser("audit-custom", help="🧬 自定义密码零代码安全体检（支持 YAML/JSON 文件或模板名：present_custom_sbox / gift64_variant / mini32_toy_spn）")
    ac_p.add_argument("spec", help="YAML/JSON 文件路径或内置模板名")
    ac_p.add_argument("--rounds", type=int, default=3, help="CP-SAT 区分器轮数")
    ac_p.add_argument("--r-in", type=int, default=1)
    ac_p.add_argument("--r-out", type=int, default=1)
    ac_p.add_argument("--json", action="store_true")
    ac_p.set_defaults(func=cmd_audit_custom)

    le_p = sub.add_parser("library-extract-attacks", help="🔍 从全文库 PDF 自动抽取结构化攻击候补并与 KB 现存最优轮数做 Diff 对比")
    le_p.add_argument("paper_id", help="全文库 paper_id（前缀即可）或 paper_slug")
    le_p.add_argument("--mode", choices=["auto", "llm", "heuristic"], default="auto")
    le_p.add_argument("--apply", action="store_true", help="将未核验候补写入 kb/benchmarks/candidates.yaml")
    le_p.add_argument("--json", action="store_true")
    le_p.set_defaults(func=cmd_library_extract_attacks)

    ar_p = sub.add_parser("assess-research", help="🧭 立项前自主查资料/查重与科研价值评估（本地 KB + 在线 5 源文献 + GRAVEYARD 死路）")
    ar_p.add_argument("goal", nargs="+", help="研究目标或问题，如：'对 Ascon-AEAD128 做 6 轮差分-线性分析，看看有没有人做过、值不值得做'")
    ar_p.add_argument("--cipher", default=None, help="可选：显式指定算法 slug")
    ar_p.add_argument("--method", default=None, help="可选：显式指定方法（differential/linear/boomerang/integral/...）")
    ar_p.add_argument("--rounds", type=int, default=None, help="可选：显式指定目标轮数")
    ar_p.add_argument("--model", default=None, help="可选：攻击模型（single-key/related-key/weak-key/nonce-misuse/committing/quantum）")
    ar_p.add_argument("--offline", action="store_true", help="仅查本地 KB 与活记忆，不联网查外部文献")
    ar_p.add_argument("--since", default="2018-01-01", help="在线检索起始日期（默认 2018-01-01）")
    ar_p.add_argument("--auto-ingest-drafts", action="store_true", help="将本地 KB 尚未收录的在线新文献自动暂存至 kb/literature/inbox.yaml")
    ar_p.add_argument("--json", action="store_true")
    ar_p.set_defaults(func=cmd_assess_research)

    so_p = sub.add_parser("search-online", help="🌐 并发检索 IACR ePrint / OpenAlex / Crossref / arXiv / DBLP 在线密码文献并与本地 KB 去重")
    so_p.add_argument("query", nargs="+", help="检索关键词，如：'Ascon differential-linear cryptanalysis'")
    so_p.add_argument("--cipher", default=None, help="可选：目标算法 slug（严格相关过滤）")
    so_p.add_argument("--method", default=None, help="可选：攻击方法")
    so_p.add_argument("--since", default="2020-01-01")
    so_p.add_argument("--limit", type=int, default=5, help="每个数据源最多返回条数")
    so_p.add_argument("--auto-ingest-drafts", action="store_true", help="将未收录新文献自动写入 kb/literature/inbox.yaml 草稿")
    so_p.add_argument("--json", action="store_true")
    so_p.set_defaults(func=cmd_search_online)

    dir_p = sub.add_parser(
        "director",
        aliases=["auto-team"],
        help="🏛️ 只需提出一个研究主题：由 AI 首席研究员自主查重、组建研究员团队、并行波次执行、统筹管理并支持续研与 ZIP 交付",
    )
    dir_p.add_argument("topic", nargs="*", help="研究主题（或配合 --continue 传入追问指令）")
    dir_p.add_argument("--mode", choices=["auto", "local", "llm"], default="auto", help="auto=有LLM用大模型统筹/无LLM自动用本地确定性统筹")
    dir_p.add_argument("--offline", action="store_true", help="立项查重阶段不联网（仅本地 KB + 活记忆）")
    dir_p.add_argument("--max-researchers", type=int, default=5, help="初始最多组建研究员人数（3-6）")
    dir_p.add_argument("--no-parallel", action="store_true", help="禁用并行 DAG 波次（按顺序逐个运行研究员）")
    dir_p.add_argument("--continue", dest="continue_run_id", type=int, default=None, help="承接历史统筹运行 ID 的黑板成果开展下一轮续研")
    dir_p.add_argument("--export-zip", default=None, help="完成后自动导出完整科研交付包 ZIP 到指定路径")
    dir_p.add_argument("--json", action="store_true")
    dir_p.set_defaults(func=cmd_director)

    rec_p = sub.add_parser("recommend-topics", help="🎯 AI 自动选题推荐：从 356 算法 × 691 攻击中挖掘今天最值得研究的空白课题")
    rec_p.add_argument("--family", default=None, help="可选按算法家族过滤（block/aead/hash/stream/permutation/mode）")
    rec_p.add_argument("--limit", type=int, default=8)
    rec_p.add_argument("--json", action="store_true")
    rec_p.set_defaults(func=cmd_recommend_topics)

    wl_p = sub.add_parser("watch", help="🔔 课题防撞车监控列表（add / list / check / remove / schedule）")
    wl_p.add_argument("action", nargs="?", choices=["list", "add", "check", "remove", "schedule"], default="list")
    wl_p.add_argument("target", nargs="*", help="add 时为课题文本；remove/check 可传监控 ID")
    wl_p.add_argument("--cipher", default=None)
    wl_p.add_argument("--method", default=None)
    wl_p.add_argument("--since", default="2024-01-01")
    wl_p.add_argument("--id", dest="watch_id", type=int, default=None)
    wl_p.add_argument("--hour", type=int, default=8, help="schedule 每日定时巡检小时 (0-23)")
    wl_p.add_argument("--minute", type=int, default=30, help="schedule 每日定时巡检分钟 (0-59)")
    wl_p.add_argument("--offline", action="store_true")
    wl_p.add_argument("--auto-ingest-drafts", action="store_true")
    wl_p.add_argument("--json", action="store_true")
    wl_p.set_defaults(func=cmd_watch)

    dp2_p = sub.add_parser("draft-paper", help="📑 将任意 AI 研究团队统筹记录一键生成 Overleaf 可编译 LaTeX 论文草稿 (.tex / .zip)")
    dp2_p.add_argument("run_id", type=int, help="AI 首席研究员统筹记录 ID（可在 /director 或 director_runs 查看）")
    dp2_p.add_argument("--style", choices=["zh_thesis", "iacr_lncs", "ieee_trans"], default="zh_thesis")
    dp2_p.add_argument("--author", default="SymAgent Autonomous Research Team")
    dp2_p.add_argument("--title", default=None)
    dp2_p.add_argument("--out", default=None, help="可选输出路径（.zip 导出完整 Overleaf 项目包，.tex 仅保存主文件）")
    dp2_p.add_argument("--json", action="store_true")
    dp2_p.set_defaults(func=cmd_draft_paper)

    ap_p = sub.add_parser("autopipeline", help="🚀 全自动无人值守科研流水线：自动选题 → 加入防撞车监控 → AI 团队并行求解 → 导出复现包与 Overleaf 论文包")
    ap_p.add_argument("--top", type=int, default=2, help="未指定 --topic 时自动选取最高价值空白课题数（1-6）")
    ap_p.add_argument("--topic", action="append", default=None, help="可选：显式指定研究主题（可多次传入）")
    ap_p.add_argument("--family", default=None, help="可选按算法家族筛选推荐选题")
    ap_p.add_argument("--mode", choices=["auto", "local", "llm"], default="auto")
    ap_p.add_argument("--online", action="store_true", help="立项查重阶段联网查询 5 大在线学术库（默认离线极速）")
    ap_p.add_argument("--style", choices=["zh_thesis", "iacr_lncs", "ieee_trans"], default="zh_thesis")
    ap_p.add_argument("--out-dir", default="data/autopipeline", help="产物输出目录")
    ap_p.add_argument("--no-watchlist", action="store_true", help="不自动注册至课题防撞车监控列表")
    ap_p.add_argument("--json", action="store_true")
    ap_p.set_defaults(func=cmd_autopipeline)

    ks_p = sub.add_parser("kb-sync", help="🔄 一键全库闭环同步（YAML 导入 + FTS 重建 + BibTeX/论文图谱刷新 + 校验 + 17 维审计 + 覆盖检查）")
    ks_p.add_argument("--no-export", action="store_true", help="跳过重新写出 docs/bibliography.bib 与 data/paper_knowledge_graph.json")
    ks_p.add_argument("--normalize-taxonomy", action="store_true", help="同时将全部未分类/非规范分类文献规范写入 kb/literature/classification.yaml")
    ks_p.add_argument("--json", action="store_true")
    ks_p.set_defaults(func=cmd_kb_sync)

    lr_p = sub.add_parser("lit-review", help="📚 一键生成多论文相关工作综述、Overleaf LaTeX 对比表与 1-to-1 对齐 BibTeX")
    lr_p.add_argument("--ciphers", default="", help="目标算法 slug，支持逗号分隔（例如 ascon,ascon-aead128,ascon-80pq）")
    lr_p.add_argument("--family", default="", help="算法家族过滤（block/aead/hash/stream/permutation/tweakable/mac）")
    lr_p.add_argument("--method", default="", help="攻击方法过滤（differential-linear/boomerang/algebraic/committing 等）")
    lr_p.add_argument("--query", default="", help="自然语言主题（用于语义检索补充相关文献）")
    lr_p.add_argument("--since", type=int, default=0, help="仅包含指定年份及之后文献/攻击")
    lr_p.add_argument("--limit", type=int, default=40, help="最多纳入文献篇数（默认 40）")
    lr_p.add_argument("--out-md", default="", help="将 Markdown 综述保存到指定路径")
    lr_p.add_argument("--out-tex", default="", help="将 Overleaf LaTeX 对比表片段保存到指定路径")
    lr_p.add_argument("--out-bib", default="", help="将 1-to-1 对齐 related_work.bib 保存到指定路径")
    lr_p.add_argument("--json", action="store_true")
    lr_p.set_defaults(func=cmd_lit_review)

    prj_p = sub.add_parser("project", help="📁 持久科研课题项目工作台（list / create / show / attach / export）")
    prj_p.add_argument("action", nargs="?", default="list", choices=["list", "create", "show", "attach", "export"])
    prj_p.add_argument("target", nargs="?", default="", help="课题标题（create）或课题 ID/Slug（show/attach/export）")
    prj_p.add_argument("--ciphers", default="", help="目标算法 slug，逗号分隔")
    prj_p.add_argument("--desc", default="", help="课题简介")
    prj_p.add_argument("--kind", default="note", help="关联产物类型（director_run/cipher/paper/watchlist/prior_art/note）")
    prj_p.add_argument("--ref", default="", help="关联产物编号或 slug")
    prj_p.add_argument("--title", default="", help="关联产物显示标题")
    prj_p.add_argument("--out", default="", help="导出课题 .zip 交付包路径")
    prj_p.add_argument("--style", default="zh_thesis", choices=["zh_thesis", "iacr_lncs", "ieee_trans"])
    prj_p.add_argument("--json", action="store_true")
    prj_p.set_defaults(func=cmd_project)

    gap_p = sub.add_parser("gap-hunter", help="🎯 智能知识库与科研空白猎手（Gap Hunter）")
    gap_p.add_argument("--limit", type=int, default=10)
    gap_p.add_argument("--json", action="store_true")
    gap_p.set_defaults(func=cmd_gap_hunter)

    bdg_p = sub.add_parser("budget", help="💰 查看 DeepSeek/LLM 费用预算上限、累计消耗与 AI 科研团队行前预估")
    bdg_p.add_argument("--researchers", type=int, default=5)
    bdg_p.add_argument("--model", default="deepseek-chat")
    bdg_p.add_argument("--json", action="store_true")
    bdg_p.set_defaults(func=cmd_budget)

    dos_p = sub.add_parser("dossier", help="🛡️ 一键生成指定对称密码的综合安全体检档案（KAT/前沿/求解器/综述/LaTeX）")
    dos_p.add_argument("cipher", help="算法 slug，例如 aes / present / ascon / spook / scarf")
    dos_p.add_argument("--no-solvers", action="store_true", help="跳过实时 CP-SAT/KR 求解器以加速秒级返回")
    dos_p.add_argument("--out-md", default="", help="保存 Markdown 安全档案到指定路径")
    dos_p.add_argument("--out-tex", default="", help="保存 Overleaf LaTeX 章节到指定路径")
    dos_p.add_argument("--out-bib", default="", help="保存 1-to-1 对齐 BibTeX 到指定路径")
    dos_p.add_argument("--json", action="store_true")
    dos_p.set_defaults(func=cmd_dossier)

    hm_p = sub.add_parser("heatmap", help="🗺️ 输出全库算法家族 × 攻击方法安全热力图（支持 CSV / Overleaf LaTeX 导出）")
    hm_p.add_argument("--out-csv", default="", help="保存热力图 CSV 到指定路径")
    hm_p.add_argument("--out-tex", default="", help="保存 Overleaf LaTeX booktabs 热力图表格到指定路径")
    hm_p.add_argument("--json", action="store_true")
    hm_p.set_defaults(func=cmd_heatmap)

    pg_p = sub.add_parser("playground", help="⚡ 实时运行全库任意算法加解密/哈希与单比特翻转雪崩调试（SAC 50%）")
    pg_p.add_argument("cipher", help="算法 slug，例如 aes / present / ascon-aead128 / sm4 / sha3 / chilow")
    pg_p.add_argument("--key", default=None, help="自定义密钥十六进制（默认载入官方 KAT）")
    pg_p.add_argument("--iv", default=None, help="自定义 Nonce/IV/Tweak 十六进制")
    pg_p.add_argument("--pt", default=None, help="自定义明文/消息十六进制")
    pg_p.add_argument("--variant", default=None, help="指定算法变体")
    pg_p.add_argument("--counter", type=int, default=None, help="计数器（流密码/CTR 可选）")
    pg_p.add_argument("--flip-target", choices=["plaintext", "key", "iv"], default="plaintext", help="单比特翻转目标")
    pg_p.add_argument("--flip-bit", type=int, default=0, help="翻转比特位索引（默认 0）")
    pg_p.add_argument("--sweep", type=int, default=0, help="可选多比特 SAC 扫描个数（如 16）")
    pg_p.add_argument("--json", action="store_true")
    pg_p.set_defaults(func=cmd_playground)

    pf_p = sub.add_parser("portfolio", help="📊 一键评估权威预置或自定义对称密码组合的 KAT、安全裕度与后量子就绪度")
    pf_p.add_argument("--preset", default="nist-lwc-finalists", help="预置组合 ID（nist-lwc-finalists / china-gm / zk-stark-hashes / pqc-256bit / low-latency-tbc / aead-standards / 5g-telecom / caesar-finalists）")
    pf_p.add_argument("--ciphers", default="", help="自定义逗号分隔算法 slug（覆盖 --preset）")
    pf_p.add_argument("--no-kats", action="store_true", help="跳过实时 KAT 执行（使用库内已核验状态）")
    pf_p.add_argument("--out-csv", default="", help="导出组合审计 CSV 到指定路径")
    pf_p.add_argument("--out-tex", default="", help="导出 Overleaf LaTeX booktabs 表格到指定路径")
    pf_p.add_argument("--json", action="store_true")
    pf_p.set_defaults(func=cmd_portfolio)

    pk_p = sub.add_parser("pick", help="🧭 按 5 级定位/家族/可执行求解器/密钥长度/抗量子筛选算法或解析中文与标准别名")
    pk_p.add_argument("--resolve", default="", help="解析单个别名/标准号并输出机器可调用清单（如 国密SM4 / FIPS 197 / Triple-DES）")
    pk_p.add_argument("--status", choices=["common", "hot", "deprecated", "legacy", "academic"], default=None, help="按 5 级使用定位筛选")
    pk_p.add_argument("--family", default=None, help="按家族筛选（block/aead/hash/stream/mac/permutation/tweakable 等）")
    pk_p.add_argument("--solver", default=None, help="按求解能力筛选（spn_cpsat/sbox_8bit_fwht/cipher_dag/key_recovery_stitcher/tweakey_cpsat/impossible_zc/quantum_maxdepth）")
    pk_p.add_argument("--min-key-bits", type=int, default=None, help="最小密钥/摘要长度过滤（如 256）")
    pk_p.add_argument("--pq-ready", action="store_true", help="仅显示非废弃且 >=256-bit 抗量子就绪算法")
    pk_p.add_argument("--q", default=None, help="附加关键词筛选")
    pk_p.add_argument("--limit", type=int, default=25)
    pk_p.add_argument("--json", action="store_true")
    pk_p.set_defaults(func=cmd_pick)

    aa_p = sub.add_parser("auto", help="🤖 通用一键全自动密码分析（支持算法名/中文简称/标准号 + 自动匹配全部求解器与迁移建议）")
    aa_p.add_argument("cipher", help="算法 slug、中文别名或标准编号（如 国密SM4 / FIPS 197 / SP 800-232 / SKINNY-128-128 / Triple-DES）")
    aa_p.add_argument("--depth", choices=["quick", "standard", "deep"], default="standard", help="分析深度（默认 standard）")
    aa_p.add_argument("--out-md", default="", help="将 Markdown 执行报告写入文件")
    aa_p.add_argument("--json", action="store_true")
    aa_p.set_defaults(func=cmd_auto)

    br_p = sub.add_parser("briefing", help="📰 生成每日自动科研与安全合规简报（全库健康/热点切入点/废弃迁移/监控与预算）")
    br_p.add_argument("--top-gaps", type=int, default=6)
    br_p.add_argument("--out-md", default="", help="将 Markdown 简报写入文件")
    br_p.add_argument("--json", action="store_true")
    br_p.set_defaults(func=cmd_briefing)

    ba_p = sub.add_parser("batch-audit", help="📦 批量运行算法 KAT 校验、SAC 雪崩测试、废弃合规识别与迁移建议")
    ba_p.add_argument("--status", choices=["common", "hot", "deprecated", "legacy", "academic"], default=None)
    ba_p.add_argument("--portfolio", default=None, help="预置组合 ID（如 china-gm / nist-lwc-finalists / pqc-256bit）")
    ba_p.add_argument("--ciphers", default="", help="自定义逗号分隔算法或别名列表（如 国密SM4,Triple-DES,MD5）")
    ba_p.add_argument("--limit", type=int, default=20)
    ba_p.add_argument("--out-csv", default="")
    ba_p.add_argument("--out-md", default="")
    ba_p.add_argument("--json", action="store_true")
    ba_p.set_defaults(func=cmd_batch_audit)

    return p


def cmd_mcp(args: argparse.Namespace) -> int:
    from . import mcp_server
    return mcp_server.serve_stdio()


def cmd_attack_frontier(args: argparse.Namespace) -> int:
    from . import long_horizon
    conn = _conn()
    if args.cipher:
        data = long_horizon.get_cipher_attack_frontier(conn, args.cipher)
        if args.json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            best = data.get("best_attack") or {}
            print(f"=== {data['cipher_name']} ({data['cipher_slug']}) 最新已知最佳攻击复杂度前沿 ===")
            print(f"总轮数: {data['total_rounds']} | 最高触及轮数: {data['best_rounds_reached']} | 安全余量: {data['security_margin_pct']}% | 记录数: {data['attack_count']}")
            if best:
                print(f"最佳攻击: {best.get('attack_type')} [{best.get('model')}] ({best.get('year')}) | Time=2^{best.get('time_log2')} | Data=2^{best.get('data_log2')} | Mem=2^{best.get('memory_log2')}")
                print(f"出处论文: {best.get('source_title') or best.get('source_slug')} ({best.get('source_authors') or '-'}, {best.get('source_venue') or '-'}) [slug={best.get('source_slug')}]")
                if best.get("notes"):
                    print(f"说明: {best['notes']}")
            std = data.get("standard_best_attack") or {}
            if std and std.get("id") != best.get("id"):
                print(f"标准单密钥/固定IV前沿: {std.get('rounds_broken') or std.get('distinguisher_rounds')}/{std.get('total_rounds') or data['total_rounds']}r {std.get('attack_type')} ({std.get('year')}) | 论文: {std.get('source_title') or std.get('source_slug')} [{std.get('source_slug')}]")
        return 0
    rows = long_horizon.list_all_attack_frontiers(conn)
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for r in rows:
            title = (r.get("best_source_title") or r.get("best_source_slug") or "-")[:56]
            print(f"{r['cipher_slug']:20s} | {r['best_rounds_reached']}/{r['total_rounds']}r ({r.get('best_model') or '-':14s}) | {r['best_attack_type'] or '-':22s} | {r.get('best_year') or '-'} | {title} [{r.get('best_source_slug') or '-'}]")
    return 0


def cmd_mission(args: argparse.Namespace) -> int:
    from . import long_horizon
    conn = _conn()
    act = args.action
    if act == "list":
        rows = long_horizon.list_missions(conn)
        print(json.dumps(rows, ensure_ascii=False, indent=2) if args.json else "\n".join(
            f"#{m['id']} [{m['status']}] {m['cipher_slug']} ({m['current_iteration']}/{m['max_iterations']}) discoveries={m['discovery_count']} | {m['title']}"
            for m in rows
        ) or "暂无长程探索任务。")
        return 0
    if act == "start":
        if not args.cipher:
            print("error: --cipher is required for mission start", file=sys.stderr)
            return 2
        m = long_horizon.create_mission(
            conn,
            goal=args.goal or f"自主探索 {args.cipher} 的降轮区分器与最新攻击边界",
            cipher_slug=args.cipher,
            direction=args.direction or "auto",
            max_iterations=args.max_iterations,
            stop_on_discovery=bool(args.stop_on_discovery),
        )
        if args.background:
            res = long_horizon.start_mission_background(DB_PATH, int(m["id"]))
        else:
            res = long_horizon.run_mission(conn, int(m["id"]), max_steps=args.steps)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"任务 #{res['id']} 状态={res['status']} 进度={res['current_iteration']}/{res['max_iterations']} 发现数={res['discovery_count']} 最佳={res.get('best_summary')}")
        return 0
    if act == "step":
        res = long_horizon.run_mission(conn, int(args.id), max_steps=args.steps or 1)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"任务 #{res['id']} 状态={res['status']} 进度={res['current_iteration']}/{res['max_iterations']} 发现数={res['discovery_count']}")
        return 0
    if act == "status":
        res = long_horizon.get_mission(conn, int(args.id))
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"任务 #{res['id']} [{res['status']}] {res['cipher_slug']} 进度={res['current_iteration']}/{res['max_iterations']} 发现={res['discovery_count']} 最佳={res.get('best_summary')}")
        return 0
    if act == "stop":
        res = long_horizon.stop_mission(conn, int(args.id))
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"任务 #{res['id']} 已停止（status={res['status']}）")
        return 0
    return 2


def cmd_spn_hull(args: argparse.Namespace) -> int:
    from .analysis import spn_hull
    if args.linear:
        res = spn_hull.estimate_linear_hull(
            args.cipher.lower(), args.rounds, max_trails=args.max_trails, timeout=args.timeout
        )
    else:
        res = spn_hull.estimate_diff_hull(
            args.cipher.lower(), args.rounds, max_trails=args.max_trails, timeout=args.timeout
        )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        kind = "线性壳 (ELP)" if args.linear else "差分壳 (Hull)"
        best = res.get("best_correlation_log2") if args.linear else res.get("best_log2")
        hull = res.get("log2_sum_squares") if args.linear else res.get("log2_lower_bound")
        gain = res.get("gap_sq_vs_best") if args.linear else res.get("gap_log2")
        print(f"=== {args.cipher.upper()} {args.rounds}r {kind} 聚类估计 ===")
        print(f"轨迹数: {res.get('trail_count')} | 单条最优: 2^({best}) | 多轨迹壳: 2^({hull}) | 聚类增益: +{gain} bits")
    return 0


def cmd_rebound(args: argparse.Namespace) -> int:
    from .analysis import rebound_analyzer
    res = rebound_analyzer.analyze_rebound(
        args.cipher.lower(),
        inbound_rounds=args.inbound,
        outbound_forward=args.out_fwd,
        outbound_backward=args.out_bwd,
        seed=args.seed,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        inb = res.get("concrete_inbound_pair") or {}
        print(f"=== {args.cipher.upper()} Rebound 回弹分析 ({res.get('total_rounds')} 轮) ===")
        print(f"入站轮数: {args.inbound} | 出站: {args.out_bwd}+{args.out_fwd} | 入站 DoF: {res.get('inbound_dof_log2', '-')} bits | 出站概率: 2^({res.get('outbound_prob_log2', '-')}) | 具体入站对核验: {inb.get('verified', res.get('verified'))}")
    return 0


def cmd_mitm_dag(args: argparse.Namespace) -> int:
    from .analysis import mitm_analyzer
    res = mitm_analyzer.analyze_mitm_dag(
        args.preset.lower(), rounds=args.rounds, key_bits=args.key_bits, timeout=args.timeout
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        me = res.get("mitm_estimate") or {}
        print(f"=== {args.preset.upper()} {args.rounds}r MitM 中间相遇分析 (key={args.key_bits}b) ===")
        print(f"时间: 2^({me.get('time_log2')}) | 存储: 2^({me.get('memory_log2')}) | 匹配位数: {me.get('match_bits')} | 加速: {me.get('gain_bits')} bits ({me.get('verdict')})")
    return 0


def cmd_empirical_verify(args: argparse.Namespace) -> int:
    from .analysis import empirical_verifier
    in_v = int(str(args.in_diff), 0)
    out_v = int(str(args.out_diff), 0)
    if args.mode == "dl":
        res = empirical_verifier.verify_dl_empirical(args.cipher.lower(), args.rounds, in_v, out_v, samples=args.samples, seed=args.seed)
    elif args.mode == "boomerang":
        res = empirical_verifier.verify_boomerang_quartet_empirical(args.cipher.lower(), args.rounds, in_v, out_v, samples=args.samples, seed=args.seed)
    else:
        res = empirical_verifier.verify_differential_empirical(args.cipher.lower(), args.rounds, in_v, out_v, samples=args.samples, seed=args.seed)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== {args.cipher.upper()} {args.rounds}r 新鲜密钥实测校准 ({args.mode}) ===")
        print(f"样本量: {args.samples} | seed={args.seed} | z-score={res.get('z_score', '-')} | 实测概率/相关={res.get('empirical_prob_log2', res.get('empirical_correlation'))} | 双半确认={res.get('two_half_confirmed')}")
    return 0


def cmd_audit_sboxes_8bit(args: argparse.Namespace) -> int:
    from .analysis import sbox_analyzer
    if args.name:
        reg = sbox_analyzer.builtin_8bit_sboxes()
        key = args.name.strip().lower()
        if key not in reg:
            print(f"error: unknown 8-bit S-box '{args.name}'; available: {', '.join(sorted(reg.keys()))}", file=sys.stderr)
            return 2
        lbl, tbl = reg[key]
        res = sbox_analyzer.profile_8bit_sbox(tbl, name=lbl)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"{lbl}: DU={res['differential_uniformity']} NL={res['nonlinearity']} L={res['linearity']} DBN={res['differential_branch_number']} deg={res['min_coordinate_degree']}..{res['algebraic_degree']} fixed={res['fixed_points_count']} inv={res['is_involution']}")
        return 0
    res = sbox_analyzer.audit_all_8bit_sboxes()
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        items = res.get("items") or []
        print(f"=== SymAgent 全部 {len(items)} 个真实 8-bit S 盒密码学指标审计 ===")
        for s in items:
            print(f"{s['name']:36s} | DU={s['differential_uniformity']:3d} | NL={s['nonlinearity']:3d} | L={s['linearity']:3d} | DBN={s['differential_branch_number']} | deg={s['min_coordinate_degree']}..{s['algebraic_degree']} | fixed={s['fixed_points_count']:2d} | inv={str(s['is_involution']):5s}")
    return 0


def cmd_dag_prove(args: argparse.Namespace) -> int:
    from .analysis import cipher_ir
    dag = cipher_ir.build_preset_dag(args.preset.lower(), rounds=args.rounds)
    in_v = int(str(args.in_hex), 0)
    out_v = int(str(args.out_hex), 0)
    in_d = {name: (in_v if i == 0 else 0) for i, name in enumerate(dag.inputs())}
    out_d = {name: (out_v if i == 0 else 0) for i, name in enumerate(dag.outputs())}
    if args.mode == "zero-correlation":
        res = dag.check_zero_correlation(in_d, out_d, timeout=args.timeout)
    else:
        res = dag.check_impossible_differential(in_d, out_d, timeout=args.timeout)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        proven = bool(res.get("impossible") or res.get("zero_correlation") or res.get("status") in ("impossible", "zero_correlation"))
        print(f"=== CipherDAG {args.preset.upper()} {args.rounds}r 形式化证明 ({args.mode}) ===")
        print(f"状态: {res.get('status')} | 证明不可达: {proven}")
    return 0


def cmd_wide_trail(args: argparse.Namespace) -> int:
    from .analysis import wide_trail
    if args.slug:
        mat = wide_trail.analyze_diffusion_matrix(args.slug.lower())
        wt = wide_trail.prove_wide_trail_active_bound(args.slug.lower(), rounds=args.rounds, timeout=args.timeout)
        res = {"matrix": mat, "wide_trail_bound": wt, "verified": bool(mat["verified"] and wt["verified"])}
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"=== 宽轨迹扩散层证明：{mat['name']} ({args.rounds} 轮) ===")
            print(f"DBN={mat['differential_branch_number']} | LBN={mat['linear_branch_number']} | MDS={mat['is_mds']} | 对合={mat['is_involutive']} | {args.rounds}r 最优活跃 S 盒={wt['min_active_sboxes']} ({wt['per_round_active']}, status={wt['status']})")
        return 0
    res = wide_trail.audit_all_diffusion_layers()
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 全部 {res['count']} 种对称密码扩散层 MDS 与 4 轮宽轨迹审计 (MDS={res['mds_count']}, 全核验={res['all_verified']}) ===")
        for it in res["items"]:
            print(f"{it['name']:32s} | DBN={it['differential_branch_number']} LBN={it['linear_branch_number']} | MDS={str(it['is_mds']):5s} | inv={str(it['is_involutive']):5s} | 4r={it['four_round_min_active']:2d} {it['four_round_per_round']}")
    return 0


def cmd_cond_cube(args: argparse.Namespace) -> int:
    from .analysis import conditional_cube
    rounds = args.rounds if args.rounds is not None else (3 if args.cipher == "ascon" else 288)
    res = conditional_cube.analyze_conditional_cube(args.cipher, rounds=rounds, cube_dim=args.cube_dim, seed=args.seed)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 条件立方分析：{res['cipher'].upper()} ({res.get('method')}) ===")
        if res["cipher"] == "ascon":
            mc = res.get("mean_balanced_bits_conditioned", 0.0)
            mp = res.get("mean_balanced_bits_plain", 0.0)
            gain = round(float(mc) - float(mp), 2)
            print(f"轮数={res['rounds']} | 立方维数={res['cube_dimension']} | 条件平均平衡位={mc}/320 vs 朴素={mp}/320 (坍缩增益 +{gain} bits) | verified={res['verified']}")
        else:
            print(f"初始化轮数={res['init_rounds']}/{res['full_init_rounds']} | BLR={res['blr_passed']}/{res['blr_trials']} | 线性密钥位={len(res['recovered_linear_key_bits'])} | 新鲜密钥校验={res['fresh_key_verified']} | verified={res['verified']}")
    return 0


def cmd_dfa_cpa(args: argparse.Namespace) -> int:
    from .analysis import fault_sidechannel
    if args.mode == "dfa":
        res = fault_sidechannel.run_aes128_dfa_piret_quisquater(seed=args.seed)
    elif args.mode == "cpa":
        res = fault_sidechannel.run_aes128_cpa_simulation(num_traces=args.traces, noise_sigma=args.noise, seed=args.seed)
    elif args.mode == "sifa":
        res = fault_sidechannel.run_aes_sifa_simulation(seed=args.seed)
    else:
        res = fault_sidechannel.run_physical_cryptanalysis_suite(seed=args.seed)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== AES-128 物理侧信道与故障分析 ({args.mode}) | verified={res['verified']} ===")
        if args.mode == "suite":
            print(f"  DFA (Piret-Quisquater): {res['dfa_aes128']['total_faults_injected']} 故障恢复完整密钥={res['dfa_aes128']['verified']} | key={res['dfa_aes128']['recovered_master_key_hex']}")
            print(f"  CPA (Brier-Clavier-Olivier): {res['cpa_aes128']['num_traces']} 条曲线恢复={res['cpa_aes128']['bytes_recovered']}/16 字节 | avg|r|={res['cpa_aes128']['mean_best_correlation']}")
            print(f"  SIFA (CHES 2018 SEI): {res['sifa_aes_byte']['ineffective_samples']} 样本恢复字节={res['sifa_aes_byte']['recovered_key_byte']} (SEI={res['sifa_aes_byte']['best_sei']})")
        else:
            print(json.dumps({k: v for k, v in res.items() if not isinstance(v, (list, dict))}, ensure_ascii=False))
    return 0


def cmd_quantum_eval(args: argparse.Namespace) -> int:
    from .analysis import quantum_analyzer
    if args.mode == "grover":
        res = quantum_analyzer.evaluate_grover_maxdepth(args.cipher.lower())
    elif args.mode == "collision":
        res = quantum_analyzer.evaluate_quantum_collision(args.digest_bits)
    elif args.mode == "simon":
        res = quantum_analyzer.evaluate_simon_and_gms(args.construction.lower())
    else:
        res = quantum_analyzer.audit_quantum_portfolio()
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if args.mode == "portfolio":
            print(f"=== 后量子对称密码资源全量评估 ({res['grover_count']} 种原语) ===")
            for g in res["grover_profiles"]:
                md40 = g["maxdepth_tradeoffs"][0]
                print(f"{g['name']:18s} | Cat-{g['nist_pq_category']} | 无约束 T=2^{g['unconstrained_t_gates_log2']:<5.1f} DW=2^{g['unconstrained_dw_cost_log2']:<5.1f} | MAXDEPTH 2^40: T=2^{md40['total_t_gates_log2']:<5.1f} DW=2^{md40['dw_cost_log2']:<5.1f}")
        elif args.mode == "grover":
            print(f"=== Grover + MAXDEPTH 评估：{res['name']} (NIST Cat-{res['nist_pq_category']}) ===")
            print(f"无约束: T=2^{res['unconstrained_t_gates_log2']} | Depth=2^{res['unconstrained_t_depth_log2']} | DW=2^{res['unconstrained_dw_cost_log2']}")
            for m in res["maxdepth_tradeoffs"]:
                print(f"  MAXDEPTH=2^{m['maxdepth_log2']}: 并行机 2^{m['parallel_machines_log2']} | 总 T-门 2^{m['total_t_gates_log2']} | DW 2^{m['dw_cost_log2']}")
        else:
            print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_hash_collision(args: argparse.Namespace) -> int:
    from .analysis import hash_collision_engine
    if args.mode == "md4_multistep":
        res = hash_collision_engine.analyze_md4_modular_and_multistep(samples=128, seed=args.seed)
    elif args.mode == "sha256_neutral":
        res = hash_collision_engine.analyze_sha256_neutral_bits(target_step=10, trials=64, seed=args.seed)
    elif args.mode == "expandable_preimage":
        res = hash_collision_engine.run_expandable_second_preimage(state_bits=16, k=5, seed=args.seed)
    elif args.mode == "diamond_herding":
        res = hash_collision_engine.run_diamond_herding_attack(state_bits=16, k=4, seed=args.seed)
    else:
        res = hash_collision_engine.run_hash_collision_suite(seed=args.seed)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 哈希碰撞/消息修改/放牧分析 ({args.mode}) | verified={res['verified']} ===")
        if args.mode == "suite":
            print(f"  MD4 多步修改: R1={res['md4_modular_multistep']['single_step_r1_16cond_pass']}, R2_step16={res['md4_modular_multistep']['multi_step_r2_step16_pass']}")
            print(f"  SHA-256 中立比特: {res['sha256_neutral_bits']['neutral_bits_available']} bits strictly neutral")
            print(f"  Kelsey-Schneier 第二原像: digest={res['expandable_second_preimage']['second_preimage_digest_hex']} (speedup {res['expandable_second_preimage']['empirical_speedup_factor']}x)")
            print(f"  Kelsey-Kohno 钻石放牧: 16 leaves -> commit={res['diamond_herding']['committed_digest_hex']} (online speedup {res['diamond_herding']['online_speedup_vs_bruteforce']}x)")
        else:
            print(json.dumps({k: v for k, v in res.items() if not isinstance(v, (list, dict))}, ensure_ascii=False))
    return 0


def cmd_neural_dist(args: argparse.Namespace) -> int:
    from .analysis import neural_distinguisher
    res = neural_distinguisher.train_and_evaluate_neural_distinguisher(
        args.cipher, rounds=args.rounds, train_samples=args.train_samples, test_samples=args.test_samples, seed=args.seed
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        te = res["heldout_fresh_key_test"]
        neg = res["high_round_negative_control"]
        kr = res.get("neural_key_recovery") or {}
        print(f"=== Gohr 纯 Python 神经区分器：{args.cipher.upper()} {args.rounds}r | verified={res['verified']} ===")
        print(f"  新鲜密钥留出测试: acc={te['accuracy']} (TPR={te['tpr']}, TNR={te['tnr']}, z={te['z_score']})")
        print(f"  高轮随机阴性对照 ({neg['rounds']}r): acc={neg['accuracy']} (clean={neg['clean_random']})")
        if kr:
            print(f"  神经密钥恢复 ({kr['attacked_rounds']}r): 真实子密钥 {kr['true_subkey_hex']} 排名 #{kr['true_subkey_rank']}/{kr['candidates_tested']} (LLR={kr['top_llr_score']} vs {kr['runner_up_llr_score']})")
    return 0


def cmd_alg_ao(args: argparse.Namespace) -> int:
    from .analysis import algebraic_stream_ao
    if args.mode == "courtois_meier":
        res = algebraic_stream_ao.run_courtois_meier_algebraic_attack(lfsr_len=args.lfsr_len, seed=args.seed)
    elif args.mode == "ao_cico":
        res = algebraic_stream_ao.evaluate_ao_groebner_and_freelunch()
    else:
        cm = algebraic_stream_ao.run_courtois_meier_algebraic_attack(lfsr_len=args.lfsr_len, seed=args.seed)
        ao = algebraic_stream_ao.evaluate_ao_groebner_and_freelunch()
        res = {"courtois_meier": cm, "ao_cico": ao, "verified": bool(cm["verified"] and ao["verified"])}
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 流密码代数攻击 & AO/ZK CICO 分析 ({args.mode}) | verified={res['verified']} ===")
        if "courtois_meier" in res:
            cm = res["courtois_meier"]
            print(f"  Courtois-Meier LFSR-{cm['lfsr_length']}: 恢复初态={cm['recovered_state_hex']} (verified={cm['verified']}, 方程数={cm['equations_collected']})")
        if "ao_cico" in res:
            ao = res["ao_cico"]
            lc = ao["live_small_field_cico"]
            print(f"  AO/ZK CICO (F_{lc['prime_p']}): 插值精确次数={lc['interpolated_exact_degree']}, 根={lc['cico_roots_found']}, Macaulay秩={ao['macaulay_toy_rank']}")
    return 0


def cmd_tweakey(args: argparse.Namespace) -> int:
    from .analysis import tweakey_analyzer

    models = [m.strip().lower() for m in str(args.models or "").split(",") if m.strip()] or None
    if args.cipher:
        res = tweakey_analyzer.compare_tweakey_models(args.cipher.lower(), rounds=args.rounds, models=models, timeout=args.timeout)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"=== TWEAKEY CP-SAT 活跃 S 盒证明：{res['name']} ({args.rounds}r) | verified={res['verified']} ===")
            for m, d in res["models"].items():
                print(f"  {m:4s}: min_active={d['min_active_sboxes']} | per_round={d['per_round_active']} | tk_lanes={d['active_tweakey_lanes']} | {d['status']} ({d['elapsed_seconds']}s)")
        return 0
    res = tweakey_analyzer.audit_all_tweakey_ciphers(rounds=args.rounds, timeout=args.timeout)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 全部 {res['count']} 种可调分组密码 {args.rounds}r SK vs TK1/TK2/TK3 CP-SAT 活跃 S 盒矩阵 ===")
        for it in res["items"]:
            s = it["summary_active_sboxes"]
            parts = " | ".join(f"{k}={v}" for k, v in s.items())
            print(f"  {it['cipher']:11s} ({it['block_bits']:3d}b): {parts} | verified={it['verified']}")
    return 0


def cmd_export_bibtex(args: argparse.Namespace) -> int:
    from . import bibtex_export

    conn = _conn()
    out_p = Path(args.out)
    if not out_p.is_absolute():
        out_p = Path.cwd() / out_p
    res = bibtex_export.export_bibtex_file(
        conn, out_p, cipher=args.cipher or None, q=args.query or None
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"已导出 {res['entries']} 篇 BibTeX 文献至 {res['path']} ({res['bytes']} bytes)")
    return 0


def cmd_arx_dl(args: argparse.Namespace) -> int:
    from .analysis import arx_dl_analyzer

    if args.cipher:
        r_arg = args.rounds if args.rounds > 0 else None
        res = arx_dl_analyzer.sweep_arx_differential_linear(args.cipher.lower(), rounds=r_arg, samples=args.samples, seed=args.seed)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            b = res["best_output_bit"]
            print(f"=== ARX 差分-线性全位扫描：{res['cipher'].upper()} ({res['rounds']}r, N={res['samples']}) | verified={res['verified']} ===")
            print(f"  最强偏置输出位: bit #{b['bit']} | corr={b['correlation']} (2^{b['abs_corr_log2']}) | z={b['z_score']} | 双半确认位={res['confirmed_biased_bits']}/{res['block_bits']}")
        return 0
    res = arx_dl_analyzer.audit_all_arx_dl(samples=args.samples, seed=args.seed)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        lmw = res["lipmaa_moriai_wallen"]
        fm = res["feistel_mitm"]
        print(f"=== ARX 模加精确概率 + 8 算法 DL 扫描 + Feistel 5r 定理审计 | all_verified={res['all_verified']} ===")
        print(f"  Lipmaa-Moriai XDP+={lmw['xdp_exact_matches']} | Wallen LAC+={lmw['lac_exact_matches']} | 5r 双射 Feistel 穷举命中={fm['exhaustive_5r_contradiction_hits']}/65536")
        for it in res["arx_dl_items"]:
            b = it["best_output_bit"]
            print(f"  {it['cipher']:10s} ({it['rounds']}r): best bit #{b['bit']:3d} corr={b['correlation']:+.4f} z={b['z_score']:6.2f} confirmed={it['confirmed_biased_bits']:3d}/{it['block_bits']}b")
    return 0


def cmd_connectivity(args: argparse.Namespace) -> int:
    from .analysis import connectivity_analyzer

    res = connectivity_analyzer.audit_all_sbox_connectivity(bits=args.bits, cipher=args.cipher or None)
    if args.division:
        res["spn_division_audit"] = connectivity_analyzer.audit_spn_division_bounds()
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== S 盒精确 BCT / FBCT / DLCT 连通表审计 ({res['total_sboxes']} 个 S 盒) | verified={res['verified']} ({res['elapsed_seconds']}s) ===")
        if res.get("aes_canonical_bounds"):
            a = res["aes_canonical_bounds"]
            print(f"  AES 理论对标: DU={a['du']} | BCT={a['bct_uniformity']} | FBCT={a['fbct_uniformity']} | DLCT={a['dlct_uniformity']} | exact={a['matches_eurocrypt2018_2019_tosc2020']}")
        for sb in (res["sboxes_8bit"] + res["sboxes_4bit"])[:20]:
            print(f"  {sb['slug']:16s} ({sb['bits']}b): DU={sb['differential_uniformity']:3d} | BCT={str(sb['boomerang_uniformity']):>4s} | FBCT={sb['feistel_boomerang_uniformity']:3d} | DLCT={sb['dlct_uniformity']:3d} (|c|={sb['dlct_max_abs_corr']:.4f})")
        if "spn_division_audit" in res:
            for d in res["spn_division_audit"]["items"]:
                print(f"  [Division] {d['cipher']:10s} {d['rounds']}r ({d['active_bits_count']} active): balanced={d['balanced_bits_found']}/{d['probed_bits']} ({d['status']})")
    return 0


def cmd_impossible_zc(args: argparse.Namespace) -> int:
    from .analysis import impossible_zc_analyzer as iz

    c = (args.cipher or "").strip().lower()
    if c:
        if c in iz.SPN_TRUNCATED_SPECS:
            sp = iz.SPN_TRUNCATED_SPECS[c]
            r = args.rounds if args.rounds > 0 else (sp.known_zc_rounds if args.mode == "zc" else sp.known_id_rounds)
            res = iz.prove_spn_impossible_or_zc(c, r, mode=args.mode)
        else:
            res = iz.prove_gfn_umethod_impossible(c)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    res = iz.audit_all_impossible_and_zc()
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 全 {res['total_ciphers']} 种 SPN/GFN 不可能差分与零相关线性形式化证明 | all_verified={res['all_verified']} ({res['elapsed_seconds']}s) ===")
        for x in res["spn_items"]:
            print(f"  [SPN] {x['cipher']:10s}: ID={x['id_rounds_proven']}r ({x['id_verified']}) | ZC={x['zc_rounds_proven']}r ({x['zc_verified']})")
        for g in res["gfn_items"]:
            print(f"  [GFN] {g['cipher']:18s}: max_ID={g['max_proven_id_rounds']}r (pairs={g['impossible_pairs_at_max_round']}, meet=r{g['witness']['meet_round']})")
    return 0


def cmd_invariant(args: argparse.Namespace) -> int:
    from .analysis import invariant_subspace_prover as isp

    m = (args.mode or "all").strip().lower()
    if m == "sbox4":
        res = isp.audit_all_sbox4_invariants()
    elif m == "midori":
        res = isp.prove_midori64_nonlinear_invariant(samples=args.samples)
    elif m == "printcipher":
        res = isp.prove_printcipher48_invariant_subspace(samples=args.samples)
    elif m == "aes":
        res = isp.prove_aes128_subspace_trails()
    else:
        res = isp.audit_all_invariants()

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if m == "all":
            sb = res["sbox4_audit"]
            md = res["midori64_nonlinear_invariant"]
            pc = res["printcipher48_invariant_subspace"]
            ae = res["aes128_subspace_trail"]
            print(f"=== 非线性不变量与不变子空间自动证明 | all_verified={res['all_verified']} ({res['elapsed_seconds']}s) ===")
            print(f"  [32x4-bit S盒] 二次非线性不变量={sb['count_with_quadratic_invariant']}/{sb['total_sboxes_4bit']} | dim2/3陪集转移={sb['count_with_dim2_or_dim3_coset_transition']}/{sb['total_sboxes_4bit']}")
            print(f"  [MIDORI-64 16r] g={md['g_mask_hex']} (deg=2, 2^{md['weak_key_space_log2']} 弱密钥): Pr={md['weak_key_invariant_probability']} vs 随机={md['random_key_control_ratio']}")
            print(f"  [PRINTcipher-48 48r] CP-SAT codim={pc['subspace_codim']} (key={pc['weak_key_hex']}): 命中={pc['weak_key_hits']}/{pc['weak_key_samples']} vs 随机={pc['random_key_hits']}/{pc['weak_key_samples']}")
            print(f"  [AES-128 Subspace] r1_const={ae['r1_constant_bytes']}/16 | r3_balanced={ae['r3_balanced_bytes']}/16 | r5_ctrl={ae['r5_control_balanced_bytes']}/16")
        else:
            print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_slide_rx(args: argparse.Namespace) -> int:
    from .analysis import algebraic_slide_prover as asp

    m = (args.mode or "all").strip().lower()
    if m == "slide":
        res = asp.prove_slide_and_advanced_slide()
    elif m == "symmetry":
        res = asp.prove_related_key_symmetries()
    elif m == "bcd":
        res = asp.prove_higher_order_bcd_degrees()
    elif m == "rx":
        res = asp.prove_rx_differential_arx()
    else:
        res = asp.audit_all_algebraic_slide_rx()

    if args.json or m != "all":
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        sl = res["slide_attacks"]
        rk = res["related_key_symmetries"]
        bcd = res["higher_order_bcd"]
        rx = res["rx_differential"]
        print(f"=== 滑动攻击、等价/反射对称性、BCD 代数次数与 RX 差分自动证明 | all_verified={res['all_verified']} ({res['elapsed_seconds']}s) ===")
        print(f"  [64r Slide] 1-period key={sl['standard_slide']['recovered_key_hex']} | 2-period ok={sl['alternating_2period_slide']['verified']}")
        print(f"  [Symmetry] TEA 4x equiv={rk['tea_equivalent_keys']['verified']} | DES comp/weak/semi={rk['des_key_symmetries']['verified']} | PRINCE alpha={rk['prince_alpha_reflection']['verified']}")
        print(f"  [BCD Degree] 56 S-boxes audited (AES deg={bcd['aes_sbox_max_degree']}, PRESENT deg={bcd['present_sbox_max_degree']}) | PRESENT 2r zero-sum={bcd['live_present_higher_order']['r2_balanced_bits']}/64")
        print(f"  [Exact RX] Daum={rx['daum_formula_exact_matches']} | 4b RXDP={rx['rxdp_4bit_exact_matches']} | SPECK32 3r aligned z={rx['speck32_3r_live_rx']['aligned_z_score']} vs rand z={rx['speck32_3r_live_rx']['random_z_score']}")
    return 0


def cmd_mode_lab(args: argparse.Namespace) -> int:
    from .analysis import aead_mode_security_lab as mlab

    res = mlab.run_mode_security_lab(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 工作模式、AEAD 与哈希安全攻防实验室 | verified={res['labs_verified']}/{res['labs_run']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:18s} ({item.get('elapsed_seconds')}s) | {item.get('title')}")
    return 0


def cmd_kb_audit(args: argparse.Namespace) -> int:
    from .analysis import kb_freshness_auditor as kba

    res = kba.run_kb_freshness_audit()
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(
            f"=== 知识库 {res['checks_total']} 维度真实性与时效性自动核查 | passed={res['checks_passed']}/{res['checks_total']} "
            f"| issues={res['total_issues']} ({res['elapsed_seconds']}s) ==="
        )
        for key, item in res["checks"].items():
            mark = "PASS" if item["passed"] else "FAIL"
            print(f"  [{mark}] {key:32s} total={item['total']} | {item['name']} | issues={len(item['issues'])}")
            for iss in item["issues"][:5]:
                print(f"         - {iss}")
    return 0 if res["all_verified"] else 1


def cmd_fpe_lab(args: argparse.Namespace) -> int:
    from .analysis import fpe_cryptanalysis_lab as flab

    res = flab.run_fpe_cryptanalysis_lab(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== FPE 格式保留加密与小域密码分析实验室 | verified={res['labs_verified']}/{res['labs_total']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:24s} ({item.get('elapsed_seconds')}s) | {item.get('title')}")
    return 0 if res["all_verified"] else 1


def cmd_sponge_lab(args: argparse.Namespace) -> int:
    from .analysis import sponge_zk_cryptanalysis_lab as slab

    res = slab.run_sponge_zk_cryptanalysis_lab(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 海绵、置换与 ZK/AO 哈希密码分析实验室 | verified={res['labs_verified']}/{res['labs_total']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:30s} ({item.get('elapsed_seconds')}s) | {item.get('title')}")
    return 0 if res["all_verified"] else 1


def cmd_telecom_kdf_lab(args: argparse.Namespace) -> int:
    from .analysis import telecom_kdf_mode_lab as tklab

    res = tklab.run_telecom_kdf_mode_lab(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 3GPP 通信完整性、KDF/HMAC 等价与历史/宽分组模式实验室 | verified={res['labs_verified']}/{res['labs_total']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:24s} ({item.get('elapsed_seconds')}s) | {item.get('title')}")
    return 0 if res["all_verified"] else 1


def cmd_quantum_lab(args: argparse.Namespace) -> int:
    from .analysis import quantum_circuit_depth_lab as qlab

    res = qlab.run_quantum_circuit_depth_lab(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 量子电路 T-深度、Simon Q2 与跨 13 家族 SAC 雪崩实验室 | verified={res['labs_verified']}/{res['labs_total']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:28s} ({item.get('elapsed_seconds')}s) | {item.get('title')}")
    return 0 if res["all_verified"] else 1


def cmd_masking_lab(args: argparse.Namespace) -> int:
    from .analysis import sidechannel_masking_fault_lab as mlab

    res = mlab.run_sidechannel_masking_fault_lab(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 硬件掩码探针安全、S 盒乘法复杂度与故障对策实验室 | verified={res['labs_verified']}/{res['labs_total']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:36s} ({item.get('elapsed_seconds')}s) | {item.get('title')}")
    return 0 if res["all_verified"] else 1


def cmd_committing_lab(args: argparse.Namespace) -> int:
    from .analysis import key_wrap_xts_committing_lab as clab

    res = clab.run_key_wrap_xts_committing_lab(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 密钥承诺（Invisible Salamanders）、全盘 XTS 与 RFC 3394 密钥封装实验室 | verified={res['labs_verified']}/{res['labs_total']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:42s} ({item.get('elapsed_seconds')}s) | {item.get('title')}")
    return 0 if res["all_verified"] else 1


def cmd_key_recovery(args: argparse.Namespace) -> int:
    from .analysis import key_recovery_stitcher as krlab

    if args.cipher:
        amode = getattr(args, "attack_mode", "differential") or "differential"
        if getattr(args, "joint", False):
            tot_r = int(args.r_in) + int(args.r_out) + int(args.dist_rounds or 3)
            res = krlab.joint_optimize_spn_key_recovery(
                cipher=args.cipher,
                total_rounds=tot_r,
                r_in=args.r_in,
                r_out=args.r_out,
                attack_mode=amode,
            )
            if getattr(args, "tikz_out", None):
                Path(args.tikz_out).write_text(krlab.render_attack_tikz(res), encoding="utf-8")
            if getattr(args, "svg_out", None):
                Path(args.svg_out).write_text(krlab.render_attack_svg(res), encoding="utf-8")
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(
                    f"=== {res['cipher_name']} Joint CP-SAT [{res['attack_mode']}] ({args.r_in}+{res['split']['r_dist']}+{args.r_out}={tot_r}r) "
                    f"| status={res['solver_status']} | metric=2^{res['joint_dist_prob_log2']} | "
                    f"outer_sk={res['joint_outer_subkey_bits']}b (saved {res['subkey_bits_saved']}b vs naive) | "
                    f"T=2^{res['joint_time_total_log2']} ==="
                )
            return 0 if res["verified"] else 1
        res = krlab.stitch_key_recovery(
            cipher=args.cipher,
            dist_rounds=args.dist_rounds,
            r_in=args.r_in,
            r_out=args.r_out,
            attack_mode=amode,
        )
        if getattr(args, "tikz_out", None):
            Path(args.tikz_out).write_text(krlab.render_attack_tikz(res), encoding="utf-8")
        if getattr(args, "svg_out", None):
            Path(args.svg_out).write_text(krlab.render_attack_svg(res), encoding="utf-8")
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            c = res["complexity"]
            dr_used = res["distinguisher"]["rounds"]
            print(f"=== {res['cipher_name']} [{res['attack_mode']}] 自动缝合 ({args.r_in}+{dr_used}+{args.r_out}={res['stitching']['total_attacked_rounds']}r) | valid={c['valid_attack']} | D=2^{c['data_log2']} T=2^{c['time_total_log2']} M=2^{c['memory_log2']} ===")
        return 0 if res["verified"] else 1

    res = krlab.run_key_recovery_stitching_lab(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 端到端自动化密钥恢复缝合实验室 | verified={res['labs_verified']}/{res['labs_total']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:36s} | {item.get('title')}")
    return 0 if res["all_verified"] else 1


def cmd_zk_algebraic(args: argparse.Namespace) -> int:
    from .analysis import zk_algebraic_solver as zklab

    res = zklab.run_zk_algebraic_solver(mode=args.mode or "all")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== ZK / FHE 素域代数次数、CICO 与 Gröbner 基实验室 | verified={res['labs_verified']}/{res['labs_total']} ({res['elapsed_seconds']}s) ===")
        for key, item in res["labs"].items():
            mark = "PASS" if item.get("verified") else "FAIL"
            print(f"  [{mark}] {key:38s} | {item.get('title')}")
    return 0 if res["all_verified"] else 1


def cmd_eval_suite(args: argparse.Namespace) -> int:
    from . import evals_benchmark

    if getattr(args, "live_llm", False):
        res = evals_benchmark.run_live_llm_ablation(
            model=getattr(args, "model", None),
            limit=int(getattr(args, "limit", 8) or 8),
            export_paths=bool(args.export),
        )
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif not res.get("ok"):
            print(f"[Live LLM Eval 未运行] {res.get('error')}")
            return 2
        else:
            print(f"=== SymAgent-Eval Live LLM 消融评测 ({res['model']} · {res['model_profile']} · {res['elapsed_seconds']}s) ===")
            for ck, st in res["ablation"].items():
                print(
                    f"  {ck:24s}: {st['passed']}/{st['total']} ({st['accuracy_pct']}%) | "
                    f"KV缓存命中={st['cache_hit_rate_pct']}% | 思考tok={st['reasoning_tokens']} | "
                    f"均延={st['mean_latency_s']}s | 费用=${st['estimated_cost_usd']:.5f}"
                )
        return 0 if res.get("ok") else 1

    res = evals_benchmark.run_eval_ablation_suite(
        record_db=bool(args.record_db),
        export_paths=bool(args.export),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        ab = res["ablation"]
        print(f"=== SymAgent-Eval-40 智能体消融评测 ({res['elapsed_seconds']}s) ===")
        print(f"  Config A (无 KB / 无求解器基线): {ab['config_a_baseline']['passed']}/40 ({ab['config_a_baseline']['accuracy_pct']}%) | 幻觉/越界={ab['config_a_baseline']['hallucination_or_overclaim_pct']}%")
        print(f"  Config B (仅 KB 检索):           {ab['config_b_kb_only']['passed']}/40 ({ab['config_b_kb_only']['accuracy_pct']}%) | 幻觉/越界={ab['config_b_kb_only']['hallucination_or_overclaim_pct']}%")
        print(f"  Config C (完整 SymAgent):        {ab['config_c_full_symagent']['passed']}/40 ({ab['config_c_full_symagent']['accuracy_pct']}%) | 幻觉/越界={ab['config_c_full_symagent']['hallucination_or_overclaim_pct']}% | 求解器核验={ab['config_c_full_symagent']['solver_verified_pct']}%")
    return 0 if res["all_verified"] else 1


def cmd_export_thesis_pack(args: argparse.Namespace) -> int:
    from . import thesis_export

    out_p = Path(args.out)
    _data, meta = thesis_export.build_thesis_pack_zip(_conn(), out_path=out_p)
    if args.json:
        print(json.dumps(meta, ensure_ascii=False, indent=2))
    else:
        print(
            f"=== 论文/毕设实验附录包已导出：{meta['output_path']} ===\n"
            f"  文件数：{meta['files_count']} | 大小：{meta['bytes']} bytes | SHA-256：{meta['sha256'][:16]}…"
        )
    return 0


def cmd_audit_custom(args: argparse.Namespace) -> int:
    from .analysis import custom_cipher_auditor

    target = str(args.spec).strip()
    if target in custom_cipher_auditor.CUSTOM_CIPHER_TEMPLATES:
        spec_in: Any = custom_cipher_auditor.CUSTOM_CIPHER_TEMPLATES[target]
    elif Path(target).is_file():
        spec_in = Path(target).read_text(encoding="utf-8")
    else:
        spec_in = target
    res = custom_cipher_auditor.audit_custom_cipher(
        spec_in,
        dist_rounds=args.rounds,
        r_in=args.r_in,
        r_out=args.r_out,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        sb = res["sbox_audit"]
        dt = res["differential_trail"]
        lt = res["linear_trail"]
        print(
            f"=== 自定义密码体检：{res['spec']['name']} ({res['spec']['block_bits']}b / {res['spec']['total_rounds']}r) | "
            f"DU={sb['differential_uniformity']} LIN={sb['linearity']} BU={sb['boomerang_uniformity']} deg={sb['algebraic_degree']} | "
            f"Diff({dt['rounds']}r)=2^{dt['probability_log2']} | Lin({lt.get('rounds', dt['rounds'])}r)=2^{lt.get('correlation_log2')} | "
            f"verified={res['verified']} ({res['elapsed_seconds']}s) ==="
        )
        for line in res["findings"]:
            print("  " + line)
    return 0 if res["verified"] else 1


def cmd_library_extract_attacks(args: argparse.Namespace) -> int:
    res = kb_extract.extract_from_library_paper(
        _conn(), args.paper_id, mode=args.mode, apply=bool(args.apply)
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if not res.get("ok"):
            print(f"ERROR: {res.get('error')}")
            return 1
        print(
            f"=== 全文攻击抽取：{res.get('paper_title')} | engine={res['engine']} | "
            f"新候补={len(res['records'])} (刷新纪录={res['new_record_count']}) | 重复={len(res['duplicates'])} ==="
        )
        for r in res["records"]:
            d = r.get("kb_diff") or {}
            print(f"  - {r['cipher_slug']} {r['attack_type']} {r.get('rounds_broken') or r.get('distinguisher_rounds')}r (p.{r.get('source_page')}) -> {d.get('summary')}")
    return 0 if res.get("ok") else 1


def cmd_assess_research(args: argparse.Namespace) -> int:
    from . import prior_art

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    goal = " ".join(args.goal).strip()
    res = prior_art.assess_research_value(
        conn,
        goal,
        cipher=args.cipher,
        method=args.method,
        target_rounds=args.rounds,
        attack_model=args.model,
        online=not bool(args.offline),
        since=str(args.since),
        auto_ingest_drafts=bool(args.auto_ingest_drafts),
        record=True,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(prior_art.render_markdown(res))
    return 0


def cmd_search_online(args: argparse.Namespace) -> int:
    from . import prior_art

    conn = _conn()
    q = " ".join(args.query).strip()
    cslug = str(args.cipher or "").strip().lower() or None
    cname = None
    if cslug:
        crow = kb.get_cipher(conn, cslug)
        if crow:
            cname = str(crow.get("name") or "")
    res = prior_art.search_online_literature(
        conn,
        q,
        cipher_name=cname,
        cipher_slug=cslug,
        method=args.method,
        since=str(args.since),
        limit_per_source=int(args.limit),
        auto_ingest_drafts=bool(args.auto_ingest_drafts),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(
            f"=== 在线 5 源文献检索 ({res['online_status']} · {res['sources_ok']}/{res['sources_total']} 源) | "
            f"命中 {res['hit_count']} 篇（KB 未收录 {res['new_not_in_kb_count']} 篇） ==="
        )
        for h in res["hits"]:
            tag = "NEW" if not h.get("in_local_kb") else "KB "
            rtxt = f" rounds={h['claimed_rounds']}" if h.get("claimed_rounds") else ""
            print(f"  [{tag}] ({h.get('year') or '-'} · {h.get('source')}) {h.get('title')}{rtxt}\n        {h.get('url') or ''}")
    return 0


def cmd_director(args: argparse.Namespace) -> int:
    from . import director

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    topic = " ".join(args.topic or []).strip()
    parallel = not bool(getattr(args, "no_parallel", False))
    cont_id = getattr(args, "continue_run_id", None)
    if cont_id is not None:
        if not topic:
            print("error: --continue requires a follow-up instruction as positional text", file=sys.stderr)
            return 2
        res = director.continue_autonomous_research(
            conn,
            int(cont_id),
            topic,
            mode=str(args.mode),
            online_prior_art=not bool(args.offline),
            max_researchers=int(args.max_researchers),
            parallel=parallel,
        )
    else:
        if not topic:
            print("error: topic is required (or pass --continue <run_id> <instruction>)", file=sys.stderr)
            return 2
        res = director.run_autonomous_research(
            conn,
            topic,
            mode=str(args.mode),
            online_prior_art=not bool(args.offline),
            max_researchers=int(args.max_researchers),
            parallel=parallel,
        )

    zip_path = getattr(args, "export_zip", None)
    if zip_path and res.get("id"):
        zbytes, zmeta = director.export_director_bundle_zip(conn, int(res["id"]))
        out_p = Path(zip_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(zbytes)
        res["exported_zip"] = {**zmeta, "path": str(out_p)}

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    else:
        print(res.get("final_report_md") or "")
        if zip_path and res.get("exported_zip"):
            ez = res["exported_zip"]
            print(f"\n📦 科研交付包已导出：{ez['path']}（{ez['files_count']} 文件 · {ez['bytes']} bytes · SHA-256={ez['sha256'][:16]}…）")
    return 0 if res.get("ok") else 1


def cmd_recommend_topics(args: argparse.Namespace) -> int:
    from . import prior_art

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    res = prior_art.recommend_research_topics(conn, family=args.family, limit=int(args.limit))
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"=== 🎯 AI 自动选题推荐（family={res['family']} · {res['count']} 项高价值空白）===")
        for idx, rec in enumerate(res["recommendations"], 1):
            print(
                f"{idx:2d}. [{rec['opportunity_score']:4.1f}分] {rec['cipher_name']} ({rec['cipher_slug']}) · "
                f"{rec['recommended_method']} | 边际={rec.get('security_margin_pct')}% | "
                f"同类KB={rec['same_method_kb_records']} | 工具={rec['tooling_readiness']}\n"
                f"    理由：{rec['rationale']}\n"
                f"    一键开研：symagent director \"{rec['suggested_topic']}\""
            )
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    from . import watchlist as watchlist_lib

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    act = str(args.action or "list").strip().lower()
    raw_target = " ".join(args.target or []).strip()

    if act == "schedule":
        from .config import ROOT as _REPO_ROOT

        sched = watchlist_lib.schedule_instructions(
            hour=int(getattr(args, "hour", 8)),
            minute=int(getattr(args, "minute", 30)),
            auto_ingest_drafts=True,
            repo_root=_REPO_ROOT,
        )
        if args.json:
            print(json.dumps(sched, ensure_ascii=False, indent=2))
        else:
            print(f"=== ⏰ 每日 {sched['time']} 自动防撞车巡检定时配置 ===")
            print("\n[Windows 任务计划程序（PowerShell / CMD 直接执行）]")
            print(sched["windows_schtasks"])
            print("\n[Linux / macOS Crontab（`crontab -e` 添加以下一行）]")
            print(sched["linux_macos_crontab"])
        return 0

    if act == "add":
        if not raw_target:
            print("error: watch add requires a topic", file=sys.stderr)
            return 2
        item = watchlist_lib.add_watch(
            conn, raw_target, cipher=args.cipher, method=args.method, since=str(args.since)
        )
        if args.json:
            print(json.dumps({"ok": True, "item": item}, ensure_ascii=False, indent=2))
        else:
            print(f"🔔 已加入防撞车监控 #{item['id']}: {item['topic']} (cipher={item.get('cipher_slug')}, method={item.get('method')})")
        return 0

    if act == "remove":
        wid = args.watch_id or (int(raw_target) if raw_target.isdigit() else None)
        if wid is None:
            print("error: watch remove requires --id <n> or positional id", file=sys.stderr)
            return 2
        ok = watchlist_lib.remove_watch(conn, wid)
        if args.json:
            print(json.dumps({"ok": ok, "watch_id": wid}, ensure_ascii=False, indent=2))
        else:
            print(f"{'✅ 已移除' if ok else '❌ 未找到'} 监控 #{wid}")
        return 0 if ok else 1

    if act == "check":
        wid = args.watch_id or (int(raw_target) if raw_target.isdigit() else None)
        res = watchlist_lib.check_watchlist(
            conn,
            watch_id=wid,
            online=not bool(args.offline),
            auto_ingest_drafts=bool(args.auto_ingest_drafts),
        )
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"=== 🔔 课题防撞车巡检完成：检查 {res['checked_count']} 项 · "
                f"新文献预警 {res['total_new_alerts']} 篇 · 暂存草稿 {res['total_drafts_added']} 篇 ==="
            )
            for it in res["items"]:
                print(f"  #{it['watch_id']} [{it['online_status']}] {it['topic']} -> {it['new_alerts_count']} 篇未收录新文献")
                for al in it.get("new_alerts") or []:
                    print(f"     🆕 ({al.get('year') or '-'} · {al.get('source')}) {al.get('title')} {al.get('url') or ''}")
        return 0

    items = watchlist_lib.list_watches(conn)
    if args.json:
        print(json.dumps({"ok": True, "count": len(items), "items": items}, ensure_ascii=False, indent=2))
    else:
        if not items:
            print("防撞车监控列表为空。使用 `symagent watch add \"Ascon differential-linear\"` 添加。")
            return 0
        for w in items:
            print(
                f"#{w['id']} {w['topic']} | cipher={w.get('cipher_slug') or '-'} method={w.get('method') or '-'} "
                f"| 上次巡检={w.get('last_checked_at') or '未巡检'} | 新预警={w.get('last_new_count', 0)}"
            )
    return 0


def cmd_draft_paper(args: argparse.Namespace) -> int:
    from . import paper_drafter

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    out_raw = getattr(args, "out", None)
    if out_raw and str(out_raw).lower().endswith(".zip"):
        zbytes, meta = paper_drafter.build_overleaf_zip(
            conn, args.run_id, style=args.style, author=args.author, title=args.title
        )
        out_p = Path(out_raw)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(zbytes)
        meta["output_path"] = str(out_p)
        if args.json:
            print(json.dumps(meta, ensure_ascii=False, indent=2))
        else:
            print(
                f"📑 Overleaf 论文项目包已导出：{out_p}\n"
                f"   模板={meta['style']} | 核验引文={meta['citations_count']} | 图表={meta['figures_count']} | "
                f"文件数={meta['files_count']} | 大小={meta['bytes']} bytes | SHA-256={meta['sha256'][:16]}…"
            )
        return 0

    draft = paper_drafter.draft_paper_from_director_run(
        conn, args.run_id, style=args.style, author=args.author, title=args.title
    )
    if out_raw:
        out_p = Path(out_raw)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(draft["tex"], encoding="utf-8")
        out_p.with_name("references.bib").write_text(draft["bib"], encoding="utf-8")
        draft["output_path"] = str(out_p)
    if args.json:
        print(json.dumps(draft, ensure_ascii=False, indent=2))
    elif out_raw:
        print(
            f"📑 LaTeX 论文草稿已保存：{out_raw}（配套 references.bib 共 {draft['verified_citations_count']} 条核验引文）"
        )
    else:
        print(draft["tex"])
    return 0


def cmd_autopipeline(args: argparse.Namespace) -> int:
    from . import autopipeline

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    res = autopipeline.run_autopipeline(
        conn,
        topics=args.topic,
        top_n=int(args.top),
        family=args.family,
        mode=str(args.mode),
        online_prior_art=bool(args.online),
        paper_style=str(args.style),
        register_watchlist=not bool(args.no_watchlist),
        out_dir=Path(args.out_dir),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    else:
        print(res.get("summary_md") or "")
        print(f"📁 全部产物已归档至：{res.get('out_dir')}（汇总报告：{res.get('summary_path')}）")
    return 0 if res.get("ok") else 1


def cmd_kb_sync(args: argparse.Namespace) -> int:
    from . import kb_sync

    conn = _conn()
    res = kb_sync.run_kb_sync(
        conn,
        export_artifacts=not bool(getattr(args, "no_export", False)),
        fix_fts=True,
        normalize_taxonomy=bool(getattr(args, "normalize_taxonomy", False)),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    else:
        au = res["kb_audit"]
        cv = res["coverage_2024_plus"]
        va = res["validation"]
        print(
            f"=== 🔄 SymAgent 全库闭环同步完成 ({res['elapsed_seconds']}s) ===\n"
            f"  导入：ciphers={res['ingest'].get('ciphers')} | papers={res['ingest'].get('papers')} | attacks={res['ingest'].get('attacks')} | standards={res['ingest'].get('standards')}\n"
            f"  数据校验：errors={va['errors']} | warnings={va['warnings']}\n"
            f"  17 维取证审计：{au['checks_passed']}/{au['checks_total']} PASS (issues={au['total_issues']})\n"
            f"  2024+ 覆盖：recent={cv['recent_papers']} 篇 | 空白子类={cv['missing_subcategories_count']} | 未分类文献={res['unclassified_papers']}"
        )
    return 0 if res.get("ok") else 1


def cmd_lit_review(args: argparse.Namespace) -> int:
    from . import lit_review

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    res = lit_review.generate_literature_review(
        conn,
        ciphers=args.ciphers or None,
        family=args.family or None,
        method=args.method or None,
        query_text=args.query or None,
        since_year=int(args.since) if args.since else None,
        limit_papers=int(args.limit),
    )
    if args.out_md:
        Path(args.out_md).write_text(res["markdown"], encoding="utf-8")
    if args.out_tex:
        Path(args.out_tex).write_text(res["latex_section"], encoding="utf-8")
    if args.out_bib:
        Path(args.out_bib).write_text(res["bibtex"], encoding="utf-8")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    s = res["summary"]
    print(
        f"=== 📚 相关工作综述与 SOTA 对比表：{res['scope']['title']} ===\n"
        f"  覆盖：算法={s['ciphers_count']} | 攻击基准={s['attacks_count']} | 对齐文献={s['papers_count']}（2024+ 前沿 {s['recent_2024_plus_count']} 篇）| BibTeX={s['bibtex_keys_count']}"
    )
    if not any((args.out_md, args.out_tex, args.out_bib)):
        print("\n" + res["markdown"][:2200])
    else:
        print(f"  已写出：md={args.out_md or '-'} | tex={args.out_tex or '-'} | bib={args.out_bib or '-'}")
    return 0


def cmd_project(args: argparse.Namespace) -> int:
    from . import projects as _proj

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    act = str(args.action or "list").strip().lower()
    if act == "list":
        items = _proj.list_projects(conn)
        if args.json:
            print(json.dumps({"ok": True, "projects": items}, ensure_ascii=False, indent=2))
            return 0
        print(f"=== 📁 科研课题项目（共 {len(items)} 个）===")
        for p in items:
            print(f"  #{p['id']} [{p['status']} | {p['readiness']['readiness_pct']:5.1f}%] {p['title']} (ciphers={p['target_ciphers']}, items={p['item_count']})")
        return 0
    if act == "create":
        res = _proj.create_project(conn, args.target, description=args.desc, target_ciphers=args.ciphers)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif res.get("ok"):
            p = res["project"]
            print(f"✅ 已创建科研课题 #{p['id']} ({p['slug']})：{p['title']}（就绪度 {p['readiness']['readiness_pct']}%）")
        else:
            print(f"❌ {res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok") else 1
    if act == "show":
        proj = _proj.get_project(conn, args.target)
        if not proj:
            print(f"❌ 未找到课题：{args.target}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps({"ok": True, "project": proj}, ensure_ascii=False, indent=2))
            return 0
        rd = proj["readiness"]
        print(f"=== 📁 #{proj['id']} {proj['title']} [{proj['status']} | 就绪度 {rd['readiness_pct']}%] ===")
        print(f"  目标算法：{proj['target_ciphers']} | 关联产物：{proj['item_count']} 项")
        for chk in rd["checks"]:
            print(f"  [{'x' if chk['done'] else ' '}] {chk['label']}")
        return 0
    if act == "attach":
        proj = _proj.get_project(conn, args.target)
        if not proj:
            print(f"❌ 未找到课题：{args.target}", file=sys.stderr)
            return 1
        res = _proj.attach_item(conn, proj["id"], kind=args.kind, item_ref=args.ref, title=args.title)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif res.get("ok"):
            print(f"✅ 已关联 {args.kind}:{args.ref} 至课题 #{proj['id']}（最新就绪度 {res['project']['readiness']['readiness_pct']}%）")
        else:
            print(f"❌ {res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok") else 1
    if act == "export":
        proj = _proj.get_project(conn, args.target)
        if not proj:
            print(f"❌ 未找到课题：{args.target}", file=sys.stderr)
            return 1
        blob = _proj.export_project_bundle_zip(conn, proj["id"], paper_style=args.style)
        out_p = Path(args.out or f"data/project_{proj['id']}_{proj['slug']}.zip")
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(blob)
        print(f"📦 已导出完整科研课题交付包：{out_p} ({len(blob):,} bytes)")
        return 0
    return 1


def cmd_gap_hunter(args: argparse.Namespace) -> int:
    from . import notifications

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    res = notifications.hunt_kb_and_research_gaps(conn, limit=int(args.limit))
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    print(f"=== 🎯 SymAgent 知识库与科研空白猎手（KB 就绪度 {res['kb_readiness_score']}%）===")
    for line in res.get("actionable_summary") or []:
        print(f"  - {line}")
    thin = res.get("thin_modern_ciphers") or []
    if thin:
        print(f"\n  2020+ 薄弱覆盖现代算法（前 {len(thin)} 项）：")
        for c in thin[:8]:
            print(f"    * {c['name']} ({c['slug']}, {c['year']}, attacks={c['attack_count']})")
    return 0


def cmd_budget(args: argparse.Namespace) -> int:
    conn = _conn()
    st = usage.check_budget_status(conn)
    est = usage.estimate_director_run_cost_usd(researchers=int(args.researchers), model=str(args.model))
    payload = {"ok": True, "budget": st, "preflight_estimate": est}
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    print("=== 💰 SymAgent DeepSeek / LLM 费用预算与行前预估 ===")
    print(f"  累计支出：{st['total_spent_usd']} USD | 今日支出：{st['today_spent_usd']} USD | 熔断状态：{'EXCEEDED' if st['exceeded'] else 'OK'}")
    print(f"  上限配置：SYMAGENT_MAX_COST_USD={st['max_cost_usd']} | SYMAGENT_DAILY_BUDGET_USD={st['daily_limit_usd']}")
    print(f"  行前预估（{est['researchers']} 研究员 × {est['model']}，缓存命中 {est['assumed_cache_hit_rate']}%）："
          f"{est['estimated_cost_usd']} USD（未缓存 {est['uncached_cost_usd']} USD，省 {est['estimated_savings_usd']} USD）")
    return 0


def cmd_dossier(args: argparse.Namespace) -> int:
    from . import dossier as _dossier

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    res = _dossier.generate_cipher_dossier(conn, args.cipher, run_solvers=not bool(args.no_solvers))
    if not res.get("ok"):
        print(f"❌ {res.get('error')}", file=sys.stderr)
        return 1
    if args.out_md:
        Path(args.out_md).write_text(res["markdown"], encoding="utf-8")
    if args.out_tex:
        Path(args.out_tex).write_text(res["latex"], encoding="utf-8")
    if args.out_bib:
        Path(args.out_bib).write_text(res["bibtex"], encoding="utf-8")
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    c = res["cipher"]
    kat = res["kat_verification"]
    fr = res["frontier"]
    print(f"=== 🛡️ {c['name']} ({c['slug']}) 综合安全体检档案 ({res['elapsed_seconds']}s) ===")
    print(f"  KAT 核验：{kat['passed']}/{kat['total']} PASS | 安全裕度：{fr.get('security_margin_pct')}% | 标准：{len(res['standards'])} 项 | 实时求解器：{res['solver_audit']['engines_executed']}")
    if not any((args.out_md, args.out_tex, args.out_bib)):
        print("\n" + res["markdown"][:2200])
    else:
        print(f"  已写出：md={args.out_md or '-'} | tex={args.out_tex or '-'} | bib={args.out_bib or '-'}")
    return 0


def cmd_heatmap(args: argparse.Namespace) -> int:
    from . import heatmap as _heatmap

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    rep = _heatmap.build_security_heatmap(conn)
    if args.out_csv:
        Path(args.out_csv).write_text(_heatmap.to_csv(rep), encoding="utf-8")
    if args.out_tex:
        Path(args.out_tex).write_text(_heatmap.to_latex_table(rep), encoding="utf-8")
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0
    print(f"=== 🗺️ SymAgent 家族 × 攻击方法安全热力图（{rep['total_ciphers']} 算法 · {rep['total_verified_attacks']} 核验攻击） ===")
    for row in rep["matrix"]:
        parts = [f"{c['bucket'][:4]}:{c['distinct_ciphers']}/{c['attack_count']}" for c in row["cells"] if c["attack_count"]]
        print(f"  {row['family']:14s} ({row['cipher_count']:3d} ciphers): " + (", ".join(parts) if parts else "(none)"))
    if rep.get("zero_coverage_hotspots"):
        print(f"  🎯 零覆盖研究空白热点：{len(rep['zero_coverage_hotspots'])} 项（前 3 项）：")
        for h in rep["zero_coverage_hotspots"][:3]:
            print(f"    - {h['family']} ({h['family_total_ciphers']} ciphers) × {h['bucket_label']}")
    if args.out_csv or args.out_tex:
        print(f"  已写出：csv={args.out_csv or '-'} | tex={args.out_tex or '-'}")
    return 0


def cmd_playground(args: argparse.Namespace) -> int:
    from . import playground as _pg

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    res = _pg.run_cipher_playground(
        conn,
        args.cipher,
        key_hex=args.key,
        iv_hex=args.iv,
        plaintext_hex=args.pt,
        variant=args.variant,
        counter=args.counter,
        flip_target=args.flip_target,
        flip_bit=args.flip_bit,
        sweep_bits=args.sweep,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}")
        return 1
    av = res["avalanche"]
    print(f"=== ⚡ SymAgent Live Playground: {res['name']} ({res['cipher']} · {res['mode']}) ===")
    print(f"  Output Hex     : {res['output_hex']}")
    if res["mode"] == "cipher":
        print(f"  Round-Trip Dec : {'PASS' if res['roundtrip_ok'] else 'FAIL'} ({res['decrypted_hex']})")
    print(f"  Matches KAT    : {'YES' if res['matches_official_kat'] else 'custom'}")
    print(f"  Bit-Flip Target: {av['flip_target']}[bit {av['flip_bit']}] -> HD={av['hamming_distance_bits']}/{av['total_output_bits']} ({av['avalanche_pct']}%, SAC dev {av['sac_deviation_pct']}%)")
    print(f"  XOR Diff Hex   : {av['xor_diff_hex']}")
    if res.get("sac_sweep"):
        sw = res["sac_sweep"]
        print(f"  SAC Sweep ({sw['bits_tested']}b): mean={sw['mean_avalanche_pct']}% [min={sw['min_avalanche_pct']}%, max={sw['max_avalanche_pct']}%]")
    print(f"  Elapsed        : {res['elapsed_ms']} ms")
    return 0


def cmd_portfolio(args: argparse.Namespace) -> int:
    from . import portfolio as _pf

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    rep = _pf.assess_cipher_portfolio(
        conn,
        portfolio=args.preset or None,
        ciphers=args.ciphers or None,
        run_kats=not bool(args.no_kats),
    )
    if args.out_csv:
        Path(args.out_csv).write_text(_pf.to_csv(rep), encoding="utf-8")
    if args.out_tex:
        Path(args.out_tex).write_text(_pf.to_latex_table(rep), encoding="utf-8")
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0
    s = rep["summary"]
    print(f"=== 📊 SymAgent 密码组合安全评估：{rep['portfolio']['title']} ===")
    print(
        f"  算法数: {s['cipher_count']} | KAT 通过率: {s['kat_pass_rate_pct']}% ({s['kat_passed_vectors']}/{s['kat_total_vectors']}) "
        f"| 平均安全裕度: {s['avg_security_margin_pct']}% | 后量子就绪: {s['pq_ready_count']}/{s['cipher_count']} | 耗时: {rep['elapsed_ms']}ms"
    )
    for it in rep["items"]:
        m_txt = f"{it['security_margin_pct']}%" if it["security_margin_pct"] is not None else "-"
        print(
            f"  - {it['slug']:20s} | KAT {it['kat_passed']}/{it['kat_total']} | "
            f"SOTA {str(it['best_rounds_reached'] or '-'):>3s}/{str(it['total_rounds'] or '-'):<4s} (余量 {m_txt:>6s}) | "
            f"{it['pq_grade']:13s} | {it['best_attack_type']}"
        )
    if args.out_csv or args.out_tex:
        print(f"  已写出：csv={args.out_csv or '-'} | tex={args.out_tex or '-'}")
    return 0


def cmd_pick(args: argparse.Namespace) -> int:
    from . import kb_dispatch

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    if args.resolve:
        res = kb_dispatch.get_cipher_manifest(conn, args.resolve)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("ok"):
            print(f"❌ {res.get('error')}")
            for c in res.get("candidates") or []:
                print(f"  候选：{c['slug']} ({c['name']}) {c['lifecycle_badge']}")
            return 1
        c = res["cipher"]
        print(f"=== 🧭 别名解析与能力清单：{c['name']} ({c['slug']}) {c['lifecycle_badge']} ===")
        print(f"  匹配方式: {res['resolved']['match_type']} ({int(round(res['resolved']['confidence']*100))}%) | 家族: {c['family']} | 最大密钥: {c['key_bits_max'] or '-'}b | 安全裕度: {c['safety_margin_pct'] if c['safety_margin_pct'] is not None else '-'}%")
        print(f"  可用引擎 ({res['solver_count']}): {', '.join(res['solver_ids'])}")
        if res.get("migration") and res["migration"].get("needs_migration"):
            recs = ", ".join(r["slug"] for r in res["migration"]["recommendations"])
            print(f"  ⛔ 迁移建议: {recs} | 对比: {res['migration']['compare_url']}")
        return 0

    res = kb_dispatch.smart_select_ciphers(
        conn,
        status=args.status,
        family=args.family,
        solver=args.solver,
        min_key_bits=args.min_key_bits,
        pq_ready=bool(args.pq_ready),
        query_text=args.q,
        limit=args.limit,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    print(f"=== 🧭 SymAgent 智能选型结果：匹配 {res['total_matched']} 项（显示前 {res['returned']} 项） ===")
    for it in res["items"]:
        m_txt = f"{it['safety_margin_pct']}%" if it["safety_margin_pct"] is not None else "-"
        print(f"  - {it['slug']:22s} | {it['lifecycle_badge']:8s} | {it['family']:11s} | 引擎 {it['solver_count']:2d} | 密钥 {str(it['key_bits_max'] or '-'):>4s}b | 裕度 {m_txt:>6s}")
    return 0


def cmd_auto(args: argparse.Namespace) -> int:
    from . import kb_dispatch

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    rep = kb_dispatch.auto_analyze_cipher(conn, args.cipher, depth=args.depth)
    if args.out_md and rep.get("ok"):
        Path(args.out_md).write_text(rep["markdown"], encoding="utf-8")
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("ok") else 1
    if not rep.get("ok"):
        print(f"❌ {rep.get('error')}")
        for c in rep.get("candidates") or []:
            print(f"  候选：{c['slug']} ({c['name']}) {c['lifecycle_badge']}")
        return 1
    print(rep["markdown"])
    return 0


def cmd_briefing(args: argparse.Namespace) -> int:
    from . import automation_hub

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    rep = automation_hub.generate_daily_briefing(conn, top_gaps=args.top_gaps)
    if args.out_md:
        Path(args.out_md).write_text(rep["markdown"], encoding="utf-8")
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0
    print(rep["markdown"])
    return 0


def cmd_batch_audit(args: argparse.Namespace) -> int:
    from . import automation_hub

    conn = _conn()
    kb.ensure_kb_initialized(conn, verbose=not getattr(args, "json", False))
    c_list = [x.strip() for x in args.ciphers.replace("，", ",").split(",") if x.strip()] if args.ciphers else None
    rep = automation_hub.run_batch_cipher_audit(
        conn,
        status=args.status,
        portfolio_id=args.portfolio,
        ciphers=c_list,
        limit=args.limit,
    )
    if args.out_csv and rep.get("ok"):
        Path(args.out_csv).write_text(automation_hub.to_batch_csv(rep), encoding="utf-8")
    if args.out_md and rep.get("ok"):
        Path(args.out_md).write_text(rep["markdown"], encoding="utf-8")
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("ok") else 1
    if not rep.get("ok"):
        print(f"❌ {rep.get('error')}")
        return 1
    print(rep["markdown"])
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    # Windows consoles often default to GBK; reports legitimately contain
    # Chinese punctuation and emoji.  Prefer UTF-8 and never crash on a
    # display-only encoding error.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        return cmd_web(argparse.Namespace(host="127.0.0.1", port=8000, debug=False, no_browser=False))
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
