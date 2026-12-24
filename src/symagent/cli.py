from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from . import ablation, attack, autonomy, campaign, capabilities, components, contracts, coverage, db_audit, discovery, distinguisher, evals, evidence, explore, frontier, game, graph, health, kb, kb_extract, kb_report, literature, literature_auto, memory, novelty, plans, platform_audit, review, scorecard, teacher_audit, usage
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
    conn = _conn()
    rows = query(
        conn,
        "SELECT slug,title,year,url,notes FROM papers "
        "WHERE category='inbox' OR status='draft' ORDER BY year DESC, slug LIMIT ?",
        (args.limit,),
    )
    if not rows:
        print("inbox 为空。")
        return 0
    for r in rows:
        print(f"- {r['slug']} ({r['year'] or '-'}) {r['title']}")
        if r["url"]:
            print(f"  {r['url']}")
    print(f"\n共 {len(rows)} 条草稿；分类后移到 kb/literature/index.yaml 或 attack-sources.yaml。")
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
            engine=getattr(args, "engine", "cpsat"),
        )
        print(json.dumps(
            {"id": exp["id"], "slug": exp["slug"], "status": exp["status"],
             "best": exp.get("best_result"), "report_path": exp.get("report_path")},
            ensure_ascii=False,
            indent=2,
        ))
        return 0 if exp.get("status") == "completed" else 2
    if args.method == "linear":
        if getattr(args, "engine", "cpsat") == "trail-graph":
            if cipher not in ("present", "gift"):
                print("trail-graph 线性 hull 目前只支持 PRESENT / GIFT-64")
                return 1
            from .analysis import trail_graph

            result = trail_graph.analyze(
                cipher, args.rounds,
                max_trails=args.max_trails,
                timeout=args.timeout,
                workers=args.workers,
                same_weight=args.same_weight,
            )
            if not result.get("ok"):
                print(result)
                return 2
            print(
                f"{cipher.upper()} {args.rounds} 轮 trail-graph linear: "
                f"best=2^{result['best_correlation_log2']} "
                f"sum_sq=2^{result['log2_sum_squares']} gap={result['gap_sq_vs_best']} "
                f"trails={result['trail_count']} nodes={result['graph']['node_count']} "
                f"edges={result['graph']['edge_count']} "
                f"dominant_cluster={result['dominant_cluster_share']}"
            )
            print(f"input={result['input_mask']} output={result['output_mask']}")
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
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


def cmd_plan_from_gaps(args: argparse.Namespace) -> int:
    conn = _conn()
    created = plans.create_gap_plans(conn, limit=args.limit)
    print(json.dumps({"created": len(created), "plans": created}, ensure_ascii=False, indent=2))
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
    rows = kb.list_ciphers(conn)
    print(f"{'slug':14} {'name':18} {'family':8} {'structure':12} {'block':>6} {'key':>6} {'rounds':>7}")
    print("-" * 82)
    for r in rows:
        print(
            f"{r['slug']:14} {r['name'][:18]:18} {str(r.get('family')):8} {str(r.get('structure')):12} "
            f"{str(r.get('block_bits')):>6} {str(r.get('key_bits')):>6} {str(r.get('rounds')):>7}"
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
    if getattr(args, "json_out", None):
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"wrote {args.json_out}")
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
    if result.get("recovered_key_hex"):
        print(f"恢复主密钥: {result.get('recovered_key_hex')}")
        print(f"恢复末轮密钥: {result.get('last_round_key_hex')}")
        print(f"数据: {result.get('data')}  时间模型: 2^({result.get('time_log2')})")
    if result.get("balanced_bytes_count") is not None:
        print(f"平衡字节: {result.get('balanced_bytes_count')}/16  mask={result.get('balanced_byte_mask')}")
    if result.get("verification"):
        print(f"独立复核: {result['verification']}")
    if result.get("message"):
        print(f"消息: {result['message']}")
    for entry in result.get("trail", []):
        round_no = entry.get("round", entry.get("cycle", entry.get("step", "?")))
        if "dx_in" in entry:
            print(
                f"  round {round_no}: in=({entry.get('dx_in')},{entry.get('dy_in')}) "
                f"out=({entry.get('dx_out')},{entry.get('dy_out')}) log2p={entry.get('probability_log2')}"
            )
            continue
        if "active" in entry and "columns" in entry:
            print(
                f"  round {round_no}: active={entry.get('active')} "
                f"sboxes={entry.get('active_sboxes')} columns={entry.get('columns')}"
            )
            continue
        active = entry.get("active_sboxes", entry.get("active_gates"))
        if active is None:
            active = sum(1 for s in entry.get("sboxes", []) if s.get("din") or s.get("u"))
        source = entry.get("input_mask", entry.get("input_diff", entry.get("in")))
        after = entry.get("after_linear", entry.get("after_p", entry.get("after_perm",
                 entry.get("state", entry.get("out")))))
        print(f"  round {round_no}: in={source} out={after} active={active}")


def cmd_aes_attack(args: argparse.Namespace) -> int:
    from .analysis import (aes_blackbox_campaign, aes_fault, aes_integral,
                           aes_method_transfer, aes_retracing_boomerang)

    mode = getattr(args, "mode", "attack") or "attack"
    variant = getattr(args, "variant", "AES-128") or "AES-128"
    rounds_arg = getattr(args, "rounds", None)
    rounds = (10 if mode in ("fault", "campaign", "transfer")
              else 5 if mode == "retracing"
              else 3 if mode == "distinguish" else 4) if rounds_arg is None else int(rounds_arg)
    if mode == "retracing":
        if variant.upper().replace("_", "-") not in ("AES-128", "AES128"):
            print("AES retracing-boomerang attack currently targets AES-128 only")
            return 2
        try:
            if args.record:
                conn = _conn()
                exp = pipeline.run_aes_retracing_boomerang_experiment(
                    conn, rounds=rounds, seed=args.seed,
                    max_base_pairs=int(getattr(args, "max_base_pairs", 512) or 512),
                    max_friend_pairs=int(getattr(args, "max_friend_pairs", 256) or 256),
                    key_hex=args.key,
                )
                result = exp.get("best_result") or {}
                if args.json:
                    print(json.dumps({"experiment": {
                        "id": exp.get("id"), "slug": exp.get("slug"), "status": exp.get("status"),
                        "report_path": exp.get("report_path"),
                        "benchmark_comparison": exp.get("benchmark_comparison"),
                    }, "result": result}, ensure_ascii=False, indent=2))
                else:
                    print(f"实验 #{exp.get('id')} {exp.get('slug')} 状态={exp.get('status')}")
                    print(f"报告: {exp.get('report_path')}")
                    print(aes_retracing_boomerang.to_markdown(result))
                return 0 if result.get("verified") else 2
            result = aes_retracing_boomerang.retracing_boomerang_attack(
                rounds=rounds, key_hex=args.key, seed=args.seed,
                max_base_pairs=int(getattr(args, "max_base_pairs", 512) or 512),
                max_friend_pairs=int(getattr(args, "max_friend_pairs", 256) or 256),
            )
            result["verification"] = aes_retracing_boomerang.verify_attack(result, expected_key_hex=args.key)
        except Exception as exc:
            print(f"AES retracing-boomerang attack failed: {exc}")
            return 2
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(aes_retracing_boomerang.to_markdown(result))
        return 0 if result.get("verified") else 2
    if mode == "transfer":
        if variant.upper().replace("_", "-") not in ("AES-128", "AES128"):
            print("AES method-transfer lab currently targets AES-128 only")
            return 2
        kwargs = {
            "rounds": rounds,
            "seed": args.seed,
            "cube_dim8": int(getattr(args, "cube_dim8", 4) or 4),
            "cube_dim12": int(getattr(args, "cube_dim12", 1) or 1),
            "yoyo_trials": int(getattr(args, "yoyo_trials", 12) or 12),
            "subspace_samples": int(getattr(args, "subspace_samples", 64) or 64),
            "sat_timeout": float(getattr(args, "sat_timeout", 8.0) or 8.0),
        }
        try:
            if args.record:
                conn = _conn()
                exp = pipeline.run_aes_method_transfer_experiment(
                    conn, **kwargs,
                )
                result = exp.get("best_result") or {}
                if args.json:
                    print(json.dumps({"experiment": {
                        "id": exp.get("id"), "slug": exp.get("slug"), "status": exp.get("status"),
                        "report_path": exp.get("report_path"),
                        "benchmark_comparison": exp.get("benchmark_comparison"),
                    }, "result": result}, ensure_ascii=False, indent=2))
                else:
                    print(f"实验 #{exp.get('id')} {exp.get('slug')} 状态={exp.get('status')}")
                    print(f"报告: {exp.get('report_path')}")
                    print(aes_method_transfer.to_markdown(result))
                return 0 if result.get("verified") else 2
            result = aes_method_transfer.run_transfer_lab(**kwargs)
        except Exception as exc:
            print(f"AES method-transfer lab failed: {exc}")
            return 2
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(aes_method_transfer.to_markdown(result))
        return 0 if result.get("verified") else 2
    if mode == "campaign":
        if variant.upper().replace("_", "-") not in ("AES-128", "AES128"):
            print("AES black-box campaign currently targets AES-128 only")
            return 2
        try:
            if args.record:
                conn = _conn()
                exp = pipeline.run_aes_blackbox_campaign_experiment(
                    conn, rounds=rounds, seed=args.seed,
                    active_timeout=float(getattr(args, "active_timeout", 3.0) or 3.0),
                    active_workers=2,
                    integral_trials=max(1, int(getattr(args, "trials", 2) or 2)),
                    local_inversion_trials=max(1, int(getattr(args, "local_inversion_trials", 30) or 30)),
                )
                result = exp.get("best_result") or {}
                if args.json:
                    print(json.dumps({"experiment": {
                        "id": exp.get("id"), "slug": exp.get("slug"), "status": exp.get("status"),
                        "report_path": exp.get("report_path"),
                        "benchmark_comparison": exp.get("benchmark_comparison"),
                    }, "result": result}, ensure_ascii=False, indent=2))
                else:
                    print(f"实验 #{exp.get('id')} {exp.get('slug')} 状态={exp.get('status')}")
                    print(f"报告: {exp.get('report_path')}")
                    print(aes_blackbox_campaign.to_markdown(result))
                return 0 if result.get("verified") else 2
            result = aes_blackbox_campaign.run_campaign(
                rounds=rounds, seed=args.seed,
                active_timeout=float(getattr(args, "active_timeout", 3.0) or 3.0),
                active_workers=2,
                integral_trials=max(1, int(getattr(args, "trials", 2) or 2)),
                local_inversion_trials=max(1, int(getattr(args, "local_inversion_trials", 30) or 30)),
            )
        except Exception as exc:
            print(f"AES black-box campaign failed: {exc}")
            return 2
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(aes_blackbox_campaign.to_markdown(result))
        return 0 if result.get("verified") else 2
    if mode == "plan":
        result = aes_integral.plan(rounds, variant=variant)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"AES plan: variant={variant} rounds={rounds} status={result.get('status')}")
            print(result.get("model_boundary"))
            for item in result.get("literature_best_known") or []:
                print(f"- [{item.get('variant', variant)}] {item.get('name')}: "
                      f"data=2^({item.get('data_log2')}) time=2^({item.get('time_log2')}) "
                      f"mem=2^({item.get('memory_log2')}) source={item.get('source')}")
                if item.get("boundary"):
                    print(f"  boundary: {item.get('boundary')}")
        return 0
    if mode == "distinguish":
        try:
            result = aes_integral.distinguish(
                rounds, trials=args.trials, active_byte=args.active_byte,
                seed=args.seed, key_hex=args.key,
                full_rounds=not bool(args.no_final_mixcolumns),
                variant=variant,
            )
        except Exception as exc:
            print(f"AES integral distinguisher failed: {exc}")
            return 2
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"AES integral distinguisher: rounds={result['rounds']} status={result['status']} "
                  f"balanced={result['balanced_bytes_count']}/16 mask={result['balanced_byte_mask']}")
            print(result.get("model_boundary"))
        return 0 if result.get("verified") or result.get("status") == "partial_balance" else 2
    if variant not in ("AES-128", "AES128", "aes-128"):
        print("AES Square/fault key recovery currently supports AES-128 only; use --mode distinguish for AES-192/256")
        return 2
    if mode == "fault":
        faults_per_byte = int(getattr(args, "faults_per_byte", 5) or 5)
        if args.record:
            conn = _conn()
            try:
                exp = pipeline.run_aes_fault_experiment(
                    conn, rounds=rounds, faults_per_byte=faults_per_byte,
                    seed=args.seed, key_hex=args.key,
                )
            except Exception as exc:
                print(f"AES fault attack failed: {exc}")
                return 2
            result = exp.get("best_result") or {}
            if args.json:
                print(json.dumps({"experiment": {
                    "id": exp.get("id"), "slug": exp.get("slug"), "status": exp.get("status"),
                    "report_path": exp.get("report_path"),
                    "benchmark_comparison": exp.get("benchmark_comparison"),
                }, "result": result}, ensure_ascii=False, indent=2))
            else:
                print(f"实验 #{exp.get('id')} {exp.get('slug')} 状态={exp.get('status')}")
                print(f"报告: {exp.get('report_path')}")
                print(aes_fault.to_markdown(result))
            return 0 if result.get("verified") else 2
        try:
            result = aes_fault.fault_attack(
                rounds=rounds, faults_per_byte=faults_per_byte,
                key_hex=args.key, seed=args.seed,
            )
        except Exception as exc:
            print(f"AES fault attack failed: {exc}")
            return 2
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(aes_fault.to_markdown(result))
        return 0 if result.get("verified") else 2
    if args.record:
        conn = _conn()
        try:
            exp = pipeline.run_aes_attack_experiment(
                conn, rounds=rounds, sets=args.sets,
                active_byte=args.active_byte, seed=args.seed, key_hex=args.key,
            )
        except Exception as exc:
            print(f"AES attack failed: {exc}")
            return 2
        result = exp.get("best_result") or {}
        if args.json:
            print(json.dumps({"experiment": {
                "id": exp.get("id"), "slug": exp.get("slug"), "status": exp.get("status"),
                "report_path": exp.get("report_path"),
                "benchmark_comparison": exp.get("benchmark_comparison"),
            }, "result": result}, ensure_ascii=False, indent=2))
        else:
            print(f"实验 #{exp.get('id')} {exp.get('slug')} 状态={exp.get('status')}")
            print(f"报告: {exp.get('report_path')}")
            print(aes_integral.to_markdown(result))
        return 0 if result.get("verified") else 2
    try:
        result = aes_integral.square_attack(
            rounds, sets=args.sets, active_byte=args.active_byte,
            key_hex=args.key, seed=args.seed,
        )
    except Exception as exc:
        print(f"AES attack failed: {exc}")
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(aes_integral.to_markdown(result))
    return 0 if result.get("verified") else 2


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


def cmd_empirical_diff(args: argparse.Namespace) -> int:
    from .analysis import empirical

    try:
        input_diff = int(str(args.input_diff), 16)
        target = bytes.fromhex(args.target) if args.target else None
        result = empirical.sample(
            args.cipher, variant=args.variant,
            input_diff=input_diff, samples=args.samples,
            target=target, seed=args.seed,
        ).as_dict()
    except Exception as exc:
        print(f"empirical diff failed: {exc}")
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"算法: {result['cipher']}  样本: {result['samples']}  "
              f"输出位数: {result['output_bits']}")
        print(f"输入差: {result['input_diff']}")
        if result["target_diff"]:
            print(f"目标差: {result['target_diff']}  命中: {result['target_hits']}  "
                  f"概率: {result['probability']}")
        print("高频输出差:")
        for item in result["top_differences"]:
            print(f"  {item['diff']}  x{item['count']}")
        print(result.get("message") or "")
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
        elif args.algorithm == "sha256":
            if args.target_e is None:
                raise ValueError("SHA-256 requires --target-e")
            result = hash_diff.modify_sha256_word(block, args.step, int(args.target_e, 16))
            actual = result["actual_e"]
        elif args.algorithm == "sha512":
            if args.target_e is None:
                raise ValueError("SHA-512 requires --target-e")
            result = hash_diff.modify_sha512_word(block, args.step, int(args.target_e, 16))
            actual = result["actual_e"]
        elif args.algorithm == "sm3":
            if args.target_tt1 is None:
                raise ValueError("SM3 requires --target-tt1")
            result = hash_diff.modify_sm3_word(block, args.step, int(args.target_tt1, 16))
            actual = result["actual_tt1"]
        else:
            raise ValueError("hash-modify currently supports md5, sha1, sha256, sha512 and sm3")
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
    return 0 if result.get("status") in (
        "optimal", "feasible", "heuristic", "recovered", "balanced",
    ) else 2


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
                                          budget_tokens=args.max_tokens,
                                          offline=bool(getattr(args, "offline", False)))
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_bct_analyze(args: argparse.Namespace) -> int:
    from .analysis import bct_boomerang

    if args.mode == "sboxes":
        names = [s.strip() for s in args.sboxes.split(",") if s.strip()] if args.sboxes else None
        result = bct_boomerang.benchmark_known_sboxes(names)
    else:
        result = bct_boomerang.reproduce_present_bct_paper(
            samples_1r=args.samples_1r,
            samples_3r=args.samples_3r,
            seed=args.seed,
        )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    ok = result.get("verified") if "verified" in result else result.get("all_invariants_ok")
    return 0 if ok else 2


def cmd_paper_repro(args: argparse.Namespace) -> int:
    from .analysis import paper_reproductions

    if args.list:
        print(json.dumps({"papers": paper_reproductions.list_reproductions()}, ensure_ascii=False, indent=2))
        return 0
    if args.all:
        res = paper_reproductions.run_all_reproductions()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("all_verified") else 2
    if not args.paper:
        print("Specify --paper <slug>, --all, or --list")
        return 2
    try:
        res = paper_reproductions.run_reproduction(args.paper)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("verified") else 2


def cmd_aes_10r_frontier(args: argparse.Namespace) -> int:
    from .analysis import aes_10r_frontier

    key = bytes.fromhex(args.key) if args.key else None
    if args.mode == "dfa2":
        res = aes_10r_frontier.piret_quisquater_r8_dfa(key, num_faults=args.faults, seed=args.seed)
    elif args.mode == "biclique":
        res = aes_10r_frontier.biclique_10r_subspace_verification(key, seed=args.seed)
    else:
        res = {
            "dfa2": aes_10r_frontier.piret_quisquater_r8_dfa(key, num_faults=args.faults, seed=args.seed),
            "biclique": aes_10r_frontier.biclique_10r_subspace_verification(key, seed=args.seed),
        }
        res["verified"] = bool(res["dfa2"]["verified"] and res["biclique"]["verified"])
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("verified") else 2


def cmd_aes_8to10r_feasible(args: argparse.Namespace) -> int:
    from .analysis import aes_8to10r_feasible

    key = bytes.fromhex(args.key) if args.key else None
    if args.mode == "dfa1":
        res = aes_8to10r_feasible.dfa_10r_aes128_single_fault(key, seed=args.seed)
    elif args.mode == "cache":
        res = aes_8to10r_feasible.cache_timing_10r_aes128_attack(key, seed=args.seed)
    elif args.mode == "cpa":
        res = aes_8to10r_feasible.cpa_power_10r_aes128_attack(key, seed=args.seed)
    elif args.mode == "rebound8":
        res = aes_8to10r_feasible.rebound_8r_aes128_known_key_inbound(seed=args.seed)
    else:
        r_d1 = aes_8to10r_feasible.dfa_10r_aes128_single_fault(key, seed=args.seed)
        r_ca = aes_8to10r_feasible.cache_timing_10r_aes128_attack(key, seed=args.seed)
        r_cp = aes_8to10r_feasible.cpa_power_10r_aes128_attack(key, seed=args.seed)
        r_rb = aes_8to10r_feasible.rebound_8r_aes128_known_key_inbound(seed=args.seed)
        res = {
            "dfa1_10r": r_d1,
            "cache_10r": r_ca,
            "cpa_10r": r_cp,
            "rebound_8r": r_rb,
            "verified": bool(
                r_d1.get("verified")
                and r_ca.get("verified")
                and r_cp.get("verified")
                and r_rb.get("verified")
            ),
        }
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("verified") else 2


def cmd_aes_blackbox_frontier(args: argparse.Namespace) -> int:
    from .analysis import (
        aes_7r_diff_enum,
        aes_blackbox_6r,
        aes_blackbox_exchange,
        aes_blackbox_frontier,
        aes_blackbox_id,
        aes_blackbox_mitm,
        aes_division_property,
    )

    if args.mode == "optimal10":
        res = aes_blackbox_frontier.prove_10r_wide_trail_optimal(timeout=args.timeout)
    elif args.mode == "yoyo5":
        res = aes_blackbox_frontier.blackbox_5r_aes_yoyo_distinguisher(trials=args.trials, seed=args.seed)
    elif args.mode == "sr5":
        res = aes_blackbox_frontier.blackbox_5r_small_scale_aes_integral_attack(seed=args.seed)
    elif args.mode == "sr6":
        res = aes_blackbox_6r.blackbox_6r_small_scale_aes_partial_sums_attack(
            max_sets=args.max_sets, seed=args.seed
        )
    elif args.mode == "mixture":
        res = aes_blackbox_6r.blackbox_mixture_differential_distinguisher(
            aes_trials=64, sr_pairs=130000, seed=args.seed
        )
    elif args.mode == "mult8":
        res = aes_blackbox_6r.blackbox_5r_multiple_of_8_distinguisher(
            num_cosets=4, seed=args.seed
        )
    elif args.mode == "id-barrier":
        res = {
            "cpsat_barrier": aes_blackbox_id.prove_aes128_impossible_differential_barrier(timeout=args.timeout),
            "empirical_4r": aes_blackbox_id.verify_4r_impossible_differential_empirical(seed=args.seed),
        }
        res["verified"] = bool(res["cpsat_barrier"]["verified"] and res["empirical_4r"]["verified"])
    elif args.mode == "id5":
        res = aes_blackbox_id.blackbox_5r_small_scale_aes_impossible_diff_attack(seed=args.seed)
    elif args.mode == "mitm":
        res = {
            "aes128_3r_param": aes_blackbox_mitm.verify_aes128_3r_ds_mitm_parameterization(seed=args.seed),
            "sr4_16cp_attack": aes_blackbox_mitm.blackbox_4r_sr_ds_mitm_16cp_attack(seed=args.seed),
        }
        res["verified"] = bool(res["aes128_3r_param"]["verified"] and res["sr4_16cp_attack"]["verified"])
    elif args.mode == "divprop":
        res = aes_division_property.prove_aes128_division_property_integral_barrier(timeout=args.timeout)
    elif args.mode == "exchange":
        res = aes_blackbox_exchange.blackbox_exchange_attack_verification(aes_trials=64, sr_cosets=4, seed=args.seed)
    elif args.mode == "retracing-bench":
        res = aes_blackbox_exchange.benchmark_5r_aes128_retracing_boomerang(
            num_keys=args.bench_keys, max_attempts_per_key=3, seed=args.seed
        )
    elif args.mode == "diff-enum":
        res = aes_7r_diff_enum.verify_aes128_7r_differential_enumeration_compression(trials=256, seed=args.seed)
    else:
        r_opt = aes_blackbox_frontier.prove_10r_wide_trail_optimal(timeout=args.timeout)
        r_yoyo = aes_blackbox_frontier.blackbox_5r_aes_yoyo_distinguisher(trials=args.trials, seed=args.seed)
        r_sr5 = aes_blackbox_frontier.blackbox_5r_small_scale_aes_integral_attack(seed=args.seed)
        r_sr6 = aes_blackbox_6r.blackbox_6r_small_scale_aes_partial_sums_attack(
            max_sets=args.max_sets, seed=args.seed
        )
        r_mix = aes_blackbox_6r.blackbox_mixture_differential_distinguisher(
            aes_trials=64, sr_pairs=130000, seed=args.seed
        )
        r_m8 = aes_blackbox_6r.blackbox_5r_multiple_of_8_distinguisher(
            num_cosets=4, seed=args.seed
        )
        r_idb = aes_blackbox_id.prove_aes128_impossible_differential_barrier(timeout=args.timeout)
        r_id5 = aes_blackbox_id.blackbox_5r_small_scale_aes_impossible_diff_attack(seed=args.seed)
        r_m_p = aes_blackbox_mitm.verify_aes128_3r_ds_mitm_parameterization(seed=args.seed)
        r_m_4 = aes_blackbox_mitm.blackbox_4r_sr_ds_mitm_16cp_attack(seed=args.seed)
        r_dp = aes_division_property.prove_aes128_division_property_integral_barrier(timeout=args.timeout)
        r_ex = aes_blackbox_exchange.blackbox_exchange_attack_verification(aes_trials=64, sr_cosets=4, seed=args.seed)
        r_de = aes_7r_diff_enum.verify_aes128_7r_differential_enumeration_compression(trials=256, seed=args.seed)
        res = {
            "optimal10": r_opt,
            "yoyo5": r_yoyo,
            "sr5": r_sr5,
            "sr6": r_sr6,
            "mixture": r_mix,
            "mult8": r_m8,
            "id_barrier": r_idb,
            "id5": r_id5,
            "mitm_aes128_3r": r_m_p,
            "mitm_sr4_16cp": r_m_4,
            "divprop": r_dp,
            "exchange": r_ex,
            "diff_enum_7r": r_de,
            "verified": bool(
                r_opt.get("verified")
                and r_yoyo.get("verified")
                and r_sr5.get("verified")
                and r_sr6.get("verified")
                and r_mix.get("verified")
                and r_m8.get("verified")
                and r_idb.get("verified")
                and r_id5.get("verified")
                and r_m_p.get("verified")
                and r_m_4.get("verified")
                and r_dp.get("verified")
                and r_ex.get("verified")
                and r_de.get("verified")
            ),
        }
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("verified") else 2


def cmd_aes_ablation(args: argparse.Namespace) -> int:
    from .analysis import aes_10r_ablation

    res = aes_10r_ablation.run_all_10r_ablations(seed=args.seed)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("verified") else 2


def cmd_aes_rk_192_256(args: argparse.Namespace) -> int:
    from .analysis import aes_rk_192_256

    res = aes_rk_192_256.reproduce_rk_9_10r_aes192_256(timeout=args.timeout, seed=args.seed)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("verified") else 2


def cmd_aes_hybrid_blackbox(args: argparse.Namespace) -> int:
    from .analysis import aes_128_hybrid_blackbox

    if args.mode == "sr6-hybrid":
        res = aes_128_hybrid_blackbox.hybrid_6r_partial_sums_keyschedule_attack(num_sets=args.sets, seed=args.seed)
    elif args.mode == "boom-barrier":
        res = aes_128_hybrid_blackbox.prove_aes128_boomerang_sandwich_barrier(timeout=args.timeout)
    elif args.mode == "phase-sweep":
        res = aes_128_hybrid_blackbox.sweep_aes128_1r_to_10r_blackbox_phase_transition(seed=args.seed)
    else:
        r1 = aes_128_hybrid_blackbox.hybrid_6r_partial_sums_keyschedule_attack(num_sets=args.sets, seed=args.seed)
        r2 = aes_128_hybrid_blackbox.prove_aes128_boomerang_sandwich_barrier(timeout=args.timeout)
        r3 = aes_128_hybrid_blackbox.sweep_aes128_1r_to_10r_blackbox_phase_transition(seed=args.seed)
        res = {
            "sr6_hybrid": r1,
            "boomerang_barrier": r2,
            "phase_sweep": r3,
            "verified": bool(r1.get("verified") and r2.get("verified") and r3.get("verified")),
        }
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("verified") else 2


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


def cmd_experiments_backfill(args: argparse.Namespace) -> int:
    conn = _conn()
    filled = pipeline.backfill_vector_runs(conn)
    boundaries = pipeline.annotate_reduced_boundaries(conn)
    result = {"baseline_runs_created": filled, "reduced_boundaries_annotated": boundaries}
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


def _cli_json_arg(value: Optional[str], path: Optional[str] = None):
    if path:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    if value:
        return json.loads(value)
    return {}


def cmd_live_memory(args: argparse.Namespace) -> int:
    from . import live_memory
    from .config import WORKSPACE_DIR

    ws = Path(args.workspace).resolve() if args.workspace else WORKSPACE_DIR
    if args.action == "init":
        result = live_memory.init_memory(ws)
    elif args.action == "status":
        result = live_memory.memory_status(ws)
    elif args.action == "show":
        if not args.name:
            result = live_memory.memory_injection(ws, isolation_mode=args.isolation)
        else:
            result = live_memory.read_memory(ws, args.name, isolation_mode=args.isolation)
    elif args.action == "write":
        if not args.name or args.content is None:
            raise SystemExit("--name and --content are required for write")
        try:
            result = live_memory.write_memory(
                ws, args.name, args.content, mode=args.mode,
                isolation_mode=args.isolation, archive_overflow=bool(args.archive_overflow),
            )
        except Exception as exc:
            result = {"ok": False, "error": str(exc)}
    else:
        raise SystemExit(f"unknown live-memory action: {args.action}")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_compute_job(args: argparse.Namespace) -> int:
    from .async_compute import AsyncComputeManager, recover_stale_jobs

    conn = _conn()
    manager = AsyncComputeManager(max_workers=2)
    try:
        if args.action == "submit":
            code = args.code or ""
            if args.file:
                code = Path(args.file).read_text(encoding="utf-8")
            if not code.strip():
                raise SystemExit("--code or --file is required")
            job = manager.submit(
                conn, code, timeout_seconds=args.timeout,
                requested_by="cli", workspace=args.workspace,
            )
            if args.wait:
                job = manager.wait(conn, int(job["id"]), timeout=args.timeout + 5)
            result = {"ok": True, "job": job}
        elif args.action == "list":
            result = {"ok": True, "jobs": manager.list(conn, limit=args.limit, status=args.status)}
        elif args.action == "get":
            job = manager.get(conn, int(args.job))
            result = {"ok": bool(job), "job": job}
        elif args.action == "cancel":
            result = manager.cancel(conn, int(args.job))
        elif args.action == "recover":
            result = {"ok": True, "recovered": recover_stale_jobs(conn)}
        else:
            raise SystemExit(f"unknown compute-job action: {args.action}")
    finally:
        manager.shutdown(wait=False)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_library(args: argparse.Namespace) -> int:
    from . import library

    conn = _conn()
    if args.action == "add":
        result = library.ingest_pdf(
            conn, args.path, title=args.title, authors=args.authors,
            topic=args.topic, year=args.year,
        )
    elif args.action == "list":
        result = {"ok": True, "documents": library.list_documents(conn, topic=args.topic, limit=args.limit)}
    elif args.action == "search":
        result = {"ok": True, "hits": library.search_pages(
            conn, args.query or "", doc_id=args.doc, limit=args.limit,
            approved_only=bool(args.approved_only),
        )}
    elif args.action == "read":
        result = library.read_pages(
            conn, int(args.doc), page_start=args.page_start,
            page_end=args.page_end, max_chars=args.max_chars,
        )
    elif args.action == "card-add":
        pages = [int(x) for x in str(args.pages or "").replace(",", " ").split() if x.strip()]
        deps = [x.strip() for x in str(getattr(args, "depends_on", "") or "").replace(",", " ").split() if x.strip()]
        result = library.add_card(
            conn, args.card_key, args.title or "", args.body or "",
            doc_id=args.doc, topic=args.topic, pages=pages,
            kind=getattr(args, "kind", None) or "general",
            depends_on=deps, status=args.status or "pending",
        )
    elif args.action == "card-list":
        result = {"ok": True, "cards": library.list_cards(
            conn, status=args.status, topic=args.topic, limit=args.limit,
        )}
    elif args.action == "card-show":
        card = library.get_card(conn, args.card_key)
        result = {"ok": bool(card), "card": card}
    elif args.action == "card-review":
        result = library.review_card(
            conn, args.card_key, args.status or "", reviewer=args.reviewer or "human",
            note=args.note or "",
        )
    else:
        raise SystemExit(f"unknown library action: {args.action}")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_challenge(args: argparse.Namespace) -> int:
    from . import oracle

    conn = _conn()
    if args.action == "list":
        rows = []
        for item in oracle.list_challenges():
            status = oracle.challenge_status(item)
            rows.append({**{k: v for k, v in item.items() if not k.startswith("_")},
                         "oracle_valid": status["ok"]})
        result = {"ok": True, "challenges": rows}
    elif args.action == "verify":
        witness = _cli_json_arg(args.witness, args.witness_file)
        result = oracle.verify_oracle(conn, args.challenge_id, witness, author="cli")
    elif args.action == "review":
        witness = _cli_json_arg(args.witness, args.witness_file)
        result = oracle.submit_review(
            conn, args.challenge_id, witness, args.reasoning or "",
            reviewer=args.reviewer or "blind",
        )
    elif args.action == "gate":
        result = oracle.gate_status(conn, args.challenge_id)
    elif args.action == "archive":
        result = oracle.archive_report(conn, args.challenge_id, args.out)
    else:
        raise SystemExit(f"unknown challenge action: {args.action}")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_checkpoint(args: argparse.Namespace) -> int:
    from . import checkpoints as checkpoints_lib

    conn = _conn()
    if args.action == "save":
        result = checkpoints_lib.save_checkpoint(
            conn, int(args.session), kind=args.kind or "manual", status=args.status,
        )
    elif args.action == "list":
        result = {"ok": True, "checkpoints": checkpoints_lib.list_checkpoints(
            conn, session_id=args.session, limit=args.limit,
        )}
    elif args.action == "get":
        cp = checkpoints_lib.get_checkpoint(conn, int(args.checkpoint))
        result = {"ok": bool(cp), "checkpoint": cp}
    elif args.action == "restore":
        result = checkpoints_lib.restore_checkpoint(conn, int(args.checkpoint))
    else:
        raise SystemExit(f"unknown checkpoint action: {args.action}")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_skills(args: argparse.Namespace) -> int:
    from . import skills

    if args.action == "list":
        result = {"ok": True, "skills": skills.list_skills(role=args.role)}
    elif args.action == "find":
        result = {"ok": True, "skills": skills.find_skills(args.query or "", role=args.role, limit=args.limit)}
    elif args.action == "show" or args.action == "load":
        skill = skills.get_skill(args.name or "", role=args.role)
        result = {"ok": bool(skill), "skill": skill}
    elif args.action == "validate":
        text = Path(args.name).read_text(encoding="utf-8") if args.name and Path(args.name).is_file() else (args.query or "")
        result = skills.validate_skill_text(text, strict=bool(args.strict))
        result["ok"] = bool(result.get("valid"))
    else:
        raise SystemExit(f"unknown skills action: {args.action}")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_context_fs(args: argparse.Namespace) -> int:
    from . import context_fs

    conn = _conn()
    if args.action == "ls":
        result = context_fs.list_dir(conn, args.uri or "", limit=args.limit)
    elif args.action == "tree":
        result = context_fs.tree(conn, args.uri or "", depth=args.depth, limit=args.limit)
    elif args.action == "read":
        result = context_fs.read(
            conn, args.uri or "", level=args.level, max_chars=args.max_chars,
            page_start=args.page_start, page_end=args.page_end,
        )
    elif args.action == "find":
        result = context_fs.find(
            conn, args.query or "", target_uri=args.uri or "", level=args.match_level,
            limit=args.limit, record_trace=True,
        )
    elif args.action == "traces":
        result = {"ok": True, "traces": context_fs.list_traces(conn, limit=args.limit)}
    else:
        raise SystemExit(f"unknown context-fs action: {args.action}")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_agent_commit(args: argparse.Namespace) -> int:
    from . import session_memory

    conn = _conn()
    result = session_memory.commit_session(
        conn, int(args.session), keep_last=int(args.keep_last),
        reason=args.reason or "manual",
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def cmd_llm(args: argparse.Namespace) -> int:
    cfg = load_config()
    llm = cfg.get("llm", {})
    info = {
        "provider": llm.get("provider") or "(custom)",
        "base_url": llm.get("base_url"),
        "model": llm.get("model"),
        "api_key_env": llm.get("api_key_env"),
        "key_present": bool(llm.get("api_key")),
    }
    from .config import provider_diagnostics
    info["diagnostics"] = provider_diagnostics(llm)
    print(json.dumps(info, ensure_ascii=False, indent=2))
    if not args.test:
        return 0
    from .agent.llm import LLMClient, LLMError

    client = LLMClient(llm.get("base_url", ""), llm.get("api_key", ""), llm.get("model", ""))
    try:
        data = client.chat(
            [{"role": "user", "content": "Reply with exactly: SYMAGENT_LLM_OK"}],
            temperature=0,
        )
        usage.record_usage(_conn(), llm.get("provider"), llm.get("model"), "llm_test", data)
        content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
        print(f"test: ok, reply={content[:200]}")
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
            role=getattr(args, "role", "researcher"),
            isolation_mode=getattr(args, "isolation", None),
            worker_name=getattr(args, "worker_name", None),
            workspace=getattr(args, "workspace", None),
            inject_live_memory=not bool(getattr(args, "no_live_memory", False)),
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
    from .web.app import run_server

    run_server(host=args.host, port=args.port, debug=args.debug)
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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="symagent", description="SymAgent 对称密码自动研究平台")
    sub = p.add_subparsers(dest="command", required=True)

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

    doc = sub.add_parser("doctor", help="综合体检：DB、validate、测试向量覆盖")
    doc.add_argument("--json", action="store_true")
    doc.add_argument("--strict", action="store_true", help="有 warning 时返回非零")
    doc.add_argument("--fix", action="store_true", help="执行 DB 安全维护")
    doc.add_argument("--verify", action="store_true", help="实际运行 50 组测试向量")
    doc.add_argument("--out", default=None, help="写入 Markdown，例如 docs/validation.md")
    doc.set_defaults(func=cmd_doctor)

    sub.add_parser("backends", help="查看外部求解器/平台后端是否可用").set_defaults(func=cmd_backends)

    f = sub.add_parser("find", aliases=["search-kb"], help="全文检索知识库（FTS5）")
    f.add_argument("query", nargs="+")
    f.add_argument("--kind", choices=["cipher", "standard", "paper", "attack", "template", "task"], default=None)
    f.add_argument("--limit", type=int, default=10)
    f.set_defaults(func=cmd_search_kb)

    v = sub.add_parser("validate", help="检查知识库数据质量（缺失来源、重复、空轮数）")
    v.add_argument("--limit", type=int, default=40)
    v.add_argument("--json", action="store_true")
    v.add_argument("--strict", action="store_true", help="有 warning 时返回非零")
    v.add_argument("--area", action="append", default=None,
                   help="只看某个区域，例如 attacks/ciphers/standards；可重复")
    v.set_defaults(func=cmd_validate)

    ib = sub.add_parser("inbox", help="列出待分类的文献草稿")
    ib.add_argument("--limit", type=int, default=50)
    ib.set_defaults(func=cmd_inbox)
    sub.add_parser("ciphers", help="列出算法").set_defaults(func=cmd_ciphers)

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
    g.add_argument("--json-out", default=None, help="写入 JSON 图数据，例如 kb/graph/knowledge_graph.json")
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

    aa = sub.add_parser("aes-attack", help="AES 攻击/区分器/10 轮故障模型 DFA/黑盒 10 轮负结果审计/跨密码方法迁移实验/最新文献规划")
    aa.add_argument("--mode", choices=["attack", "distinguish", "plan", "fault", "campaign", "transfer", "retracing"], default="attack",
                    help="attack=4轮Square；distinguish=积分区分器；plan=文献景观；fault=10轮故障模型DFA；campaign=黑盒10轮方法组合负结果探索；transfer=跨密码方法迁移实验；retracing=5轮retracing boomerang/yoyo密钥恢复（公共5轮复现）")
    aa.add_argument("--variant", choices=["AES-128", "AES-192", "AES-256"], default="AES-128",
                    help="AES 变体（distinguish 支持全部；attack/fault 仅 AES-128；plan 可查文献景观）")
    aa.add_argument("--rounds", type=int, default=None,
                    help="attack=4；distinguish=3；plan 任意；fault=10；campaign=10（缺省按模式自动选择）")
    aa.add_argument("--faults-per-byte", type=int, default=5,
                    help="fault 模式：每个字节位置注入的单比特故障数（默认 5，共 80 个故障密文）")
    aa.add_argument("--sets", type=int, default=3, help="独立积分集数量（每个 256 个选择明文）")
    aa.add_argument("--active-byte", type=int, default=0, help="活跃输入字节位置 0..15")
    aa.add_argument("--trials", type=int, default=3, help="distinguish/campaign 的试验数（campaign 为 10 轮积分平衡 trial 数）")
    aa.add_argument("--active-timeout", type=float, default=3.0, help="campaign 模式：10 轮 wide-trail CP-SAT 超时秒数")
    aa.add_argument("--local-inversion-trials", type=int, default=30, help="campaign 模式：每个局部反演未知位数的小规模试验数")
    aa.add_argument("--cube-dim8", type=int, default=4, help="transfer 模式：8-bit 随机 cube 数量")
    aa.add_argument("--cube-dim12", type=int, default=1, help="transfer 模式：12-bit 随机 cube 数量")
    aa.add_argument("--yoyo-trials", type=int, default=12, help="transfer 模式：每个轮数的 yoyo 试验数")
    aa.add_argument("--subspace-samples", type=int, default=64, help="transfer 模式：subspace trail 采样数")
    aa.add_argument("--sat-timeout", type=float, default=8.0, help="transfer 模式：每个 SAT 实例的子进程超时秒数")
    aa.add_argument("--max-base-pairs", type=int, default=512, help="retracing 模式：每个列旋转的最大 base pairs 数")
    aa.add_argument("--max-friend-pairs", type=int, default=256, help="retracing 模式：每个 base pair 的最大 friend pairs 数")
    aa.add_argument("--no-final-mixcolumns", action="store_true", help="distinguish 模式：末轮不含 MixColumns（AES 标准末轮）")
    aa.add_argument("--key", default=None, help="可选固定 16 字节 AES-128 密钥（十六进制）")
    aa.add_argument("--seed", type=int, default=0)
    aa.add_argument("--record", action="store_true", help="写入实验/报告/证据数据库")
    aa.add_argument("--json", action="store_true")
    aa.set_defaults(func=cmd_aes_attack)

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

    ed = sub.add_parser("empirical-diff", help="任意参考实现的经验差分采样")
    ed.add_argument("--cipher", required=True)
    ed.add_argument("--variant", default=None)
    ed.add_argument("--input-diff", default="01", help="十六进制输入差")
    ed.add_argument("--samples", type=int, default=200)
    ed.add_argument("--target", default=None, help="目标输出差（十六进制）")
    ed.add_argument("--seed", type=int, default=0)
    ed.add_argument("--json", action="store_true")
    ed.set_defaults(func=cmd_empirical_diff)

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
    hm.add_argument("--algorithm", default="md5", choices=["md5", "sha1", "sha256", "sha512", "sm3"])
    hm.add_argument("--block", required=True, help="64 字节块，十六进制")
    hm.add_argument("--step", type=int, required=True, help="MD5 0..63；SHA-1 0..79")
    hm.add_argument("--target-b", default=None, help="MD5 目标 b 状态，十六进制")
    hm.add_argument("--target-a", default=None, help="SHA-1 目标 a 状态，十六进制")
    hm.add_argument("--target-e", default=None, help="SHA-256 目标 e 状态，十六进制")
    hm.add_argument("--target-tt1", default=None, help="SM3 目标 TT1，十六进制")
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
    hl.add_argument("--engine", choices=["cpsat", "trail-graph"], default="cpsat",
                    help="linear hull 引擎：CP-SAT 枚举（cpsat）或分层图聚类/路径搜索（trail-graph）")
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

    eb = sub.add_parser("experiments-backfill", help="为旧 vector-verify 实验补 runs/results 行")
    eb.set_defaults(func=cmd_experiments_backfill)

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

    rv = sub.add_parser("review", help="用固定 rubric 对实验做审稿（支持在线 LLM 与离线确定性模式）")
    rv.add_argument("ident")
    rv.add_argument("--timeout", type=float, default=180.0)
    rv.add_argument("--max-tokens", type=int, default=5000)
    rv.add_argument("--offline", action="store_true", help="无需 LLM API，基于契约/复核/复现证据执行确定性 rubric 审稿")
    rv.set_defaults(func=cmd_review)

    bct = sub.add_parser("bct-analyze", help="复现 EUROCRYPT 2018 BCT：S 盒回旋镖均匀度与 PRESENT 实测四元组验证")
    bct.add_argument("--mode", choices=["reproduce", "sboxes"], default="reproduce")
    bct.add_argument("--sboxes", default="", help="逗号分隔的 S 盒名称（默认全部 11 个）")
    bct.add_argument("--samples-1r", type=int, default=512)
    bct.add_argument("--samples-3r", type=int, default=8192)
    bct.add_argument("--seed", type=int, default=42)
    bct.set_defaults(func=cmd_bct_analyze)

    pr = sub.add_parser("paper-repro", help="运行 20 篇经典/前沿对称密码论文的独立可复现实验")
    pr.add_argument("--paper", default=None, help="论文 slug（使用 --list 查看全部 20 篇）")
    pr.add_argument("--all", action="store_true", help="运行全部 20 篇论文复现并汇总验证状态")
    pr.add_argument("--list", action="store_true", help="列出全部可复现论文 slug")
    pr.set_defaults(func=cmd_paper_repro)

    a10 = sub.add_parser("aes-10r-frontier", help="完整 10 轮 AES-128 前沿实验：2 故障 R8-DFA 全密钥恢复 & Biclique 子空间验证")
    a10.add_argument("--mode", choices=["both", "dfa2", "biclique"], default="both")
    a10.add_argument("--faults", type=int, default=2, help="R8 MixColumns 前单字节故障密文数（默认仅 2 个）")
    a10.add_argument("--key", default=None, help="16 字节十六进制测试密钥（默认随机）")
    a10.add_argument("--seed", type=int, default=42)
    a10.set_defaults(func=cmd_aes_10r_frontier)

    af = sub.add_parser("aes-8to10r-feasible", help="8-10 轮 AES-128 低复杂度可行方案套件：1-Fault DFA / Cache-Timing / CPA Power / Known-Key 8r Rebound")
    af.add_argument("--mode", choices=["all", "dfa1", "cache", "cpa", "rebound8"], default="all")
    af.add_argument("--key", default=None, help="可选 32 hex 字符 128-bit 密钥")
    af.add_argument("--seed", type=int, default=42)
    af.set_defaults(func=cmd_aes_8to10r_feasible)

    aab = sub.add_parser("aes-ablation", help="完整 10 轮 AES-128 四维结构消融实验（去 S-box 非线性 / 去 MC / 去 SR / 同轮密钥 Slide）")
    aab.add_argument("--seed", type=int, default=42)
    aab.set_defaults(func=cmd_aes_ablation)

    ark = sub.add_parser("aes-rk-192-256", help="相关密钥 9-10 轮 AES-192 / AES-256 密码分析复现（FIPS-197 向量 + 局部碰撞 + CP-SAT）")
    ark.add_argument("--timeout", type=float, default=15.0)
    ark.add_argument("--seed", type=int, default=42)
    ark.set_defaults(func=cmd_aes_rk_192_256)

    ahb = sub.add_parser("aes-hybrid-blackbox", help="混合算法纯黑盒 AES 探索：6 轮 Partial-Sums+密钥扩展耦合(-33% CP) / Boomerang 6r-10r 边界 / 1r-10r 相变扫描")
    ahb.add_argument("--mode", choices=["all", "sr6-hybrid", "boom-barrier", "phase-sweep"], default="all")
    ahb.add_argument("--sets", type=int, default=4)
    ahb.add_argument("--timeout", type=float, default=15.0)
    ahb.add_argument("--seed", type=int, default=42)
    ahb.set_defaults(func=cmd_aes_hybrid_blackbox)

    abb = sub.add_parser("aes-blackbox-frontier", help="黑盒 AES 前沿全套件（4r-10r）：optimal10 / yoyo5 / sr5 / sr6 / mixture / mult8 / id-barrier / id5 / mitm / divprop / exchange / retracing-bench / diff-enum")
    abb.add_argument("--mode", choices=["all", "optimal10", "yoyo5", "sr5", "sr6", "mixture", "mult8", "id-barrier", "id5", "mitm", "divprop", "exchange", "retracing-bench", "diff-enum"], default="all")
    abb.add_argument("--timeout", type=float, default=30.0)
    abb.add_argument("--trials", type=int, default=512)
    abb.add_argument("--max-sets", type=int, default=8)
    abb.add_argument("--bench-keys", type=int, default=2)
    abb.add_argument("--seed", type=int, default=42)
    abb.set_defaults(func=cmd_aes_blackbox_frontier)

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

    pg = sub.add_parser("plan-from-gaps", help="按 gap radar 自动生成 needs_model 计划")
    pg.add_argument("--limit", type=int, default=5)
    pg.set_defaults(func=cmd_plan_from_gaps)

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
    lm.add_argument("--diagnose", action="store_true", help="输出脱敏 provider 诊断信息")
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
    a.add_argument("--role", default="researcher", choices=["lead", "coordinator", "researcher", "steward", "clean_room", "zero_import"])
    a.add_argument("--isolation", default=None, choices=["standard", "clean_room", "zero_import"])
    a.add_argument("--worker-name", default=None)
    a.add_argument("--workspace", default=None)
    a.add_argument("--no-live-memory", action="store_true")
    a.add_argument("--max-tool-rounds", type=int, default=12)
    a.add_argument("--max-tokens", type=int, default=0, help="token 预算；0 表示不限制")
    a.add_argument("--max-seconds", type=float, default=0.0, help="时间预算；0 表示不限制")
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

    w = sub.add_parser("web", help="启动 Web 面板")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    w.add_argument("--debug", action="store_true")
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

    lm2 = sub.add_parser("live-memory", help="有界活记忆文件（PRIMITIVES/SYMBOLIC_CARDS/GRAVEYARD/ASSUMPTIONS/ACTIVE_LEDGER）")
    lm2.add_argument("--action", choices=["init", "status", "show", "write"], default="status")
    lm2.add_argument("--name", default=None)
    lm2.add_argument("--content", default=None)
    lm2.add_argument("--mode", choices=["replace", "append"], default="replace")
    lm2.add_argument("--isolation", choices=["standard", "clean_room", "zero_import"], default="standard")
    lm2.add_argument("--archive-overflow", action="store_true")
    lm2.add_argument("--workspace", default=None)
    lm2.set_defaults(func=cmd_live_memory)

    cj = sub.add_parser("compute-job", help="异步沙箱计算作业：submit/list/get/cancel/recover")
    cj.add_argument("--action", choices=["submit", "list", "get", "cancel", "recover"], default="list")
    cj.add_argument("--code", default=None)
    cj.add_argument("--file", default=None)
    cj.add_argument("--timeout", type=float, default=120.0)
    cj.add_argument("--wait", action="store_true")
    cj.add_argument("--job", type=int, default=0)
    cj.add_argument("--status", default=None)
    cj.add_argument("--limit", type=int, default=20)
    cj.add_argument("--workspace", default=None)
    cj.set_defaults(func=cmd_compute_job)

    lb = sub.add_parser("library", help="PDF 全文页级检索与知识卡审批（add/list/search/read/card-*）")
    lb.add_argument("--action", choices=["add", "list", "search", "read", "card-add", "card-list", "card-show", "card-review"], default="list")
    lb.add_argument("--path", default=None)
    lb.add_argument("--title", default=None)
    lb.add_argument("--authors", default=None)
    lb.add_argument("--topic", default=None)
    lb.add_argument("--year", type=int, default=None)
    lb.add_argument("--doc", type=int, default=None)
    lb.add_argument("--query", default=None)
    lb.add_argument("--approved-only", action="store_true")
    lb.add_argument("--page-start", type=int, default=1)
    lb.add_argument("--page-end", type=int, default=None)
    lb.add_argument("--max-chars", type=int, default=12000)
    lb.add_argument("--card-key", default=None)
    lb.add_argument("--body", default=None)
    lb.add_argument("--pages", default="")
    lb.add_argument("--kind", choices=["general", "K1", "K2", "K3"], default="general")
    lb.add_argument("--depends-on", default="")
    lb.add_argument("--status", default=None)
    lb.add_argument("--reviewer", default="human")
    lb.add_argument("--note", default="")
    lb.add_argument("--limit", type=int, default=30)
    lb.set_defaults(func=cmd_library)

    ch = sub.add_parser("challenge", help="固定挑战 pinned oracle：list/verify/review/gate/archive")
    ch.add_argument("--action", choices=["list", "verify", "review", "gate", "archive"], default="list")
    ch.add_argument("--challenge-id", default=None)
    ch.add_argument("--witness", default=None)
    ch.add_argument("--witness-file", default=None)
    ch.add_argument("--reasoning", default="")
    ch.add_argument("--reviewer", default="blind")
    ch.add_argument("--out", default=None)
    ch.set_defaults(func=cmd_challenge)

    cp = sub.add_parser("checkpoint", help="agent session 检查点：save/list/get/restore")
    cp.add_argument("--action", choices=["save", "list", "get", "restore"], default="list")
    cp.add_argument("--session", type=int, default=None)
    cp.add_argument("--checkpoint", type=int, default=0)
    cp.add_argument("--kind", default="manual")
    cp.add_argument("--status", default=None)
    cp.add_argument("--limit", type=int, default=20)
    cp.set_defaults(func=cmd_checkpoint)

    sk = sub.add_parser("skills", help="Agent procedural skills: list/find/show/load/validate")
    sk.add_argument("--action", choices=["list", "find", "show", "load", "validate"], default="list")
    sk.add_argument("--name", default=None)
    sk.add_argument("--query", default=None)
    sk.add_argument("--role", default=None)
    sk.add_argument("--strict", action="store_true")
    sk.add_argument("--limit", type=int, default=10)
    sk.set_defaults(func=cmd_skills)

    cfs = sub.add_parser("context-fs", help="symagent:// 统一上下文文件系统：ls/tree/read/find/traces（L0/L1/L2）")
    cfs.add_argument("--action", choices=["ls", "tree", "read", "find", "traces"], default="ls")
    cfs.add_argument("--uri", default="")
    cfs.add_argument("--query", default=None)
    cfs.add_argument("--level", type=int, default=2)
    cfs.add_argument("--match-level", type=int, default=None)
    cfs.add_argument("--depth", type=int, default=2)
    cfs.add_argument("--limit", type=int, default=20)
    cfs.add_argument("--max-chars", type=int, default=12000)
    cfs.add_argument("--page-start", type=int, default=None)
    cfs.add_argument("--page-end", type=int, default=None)
    cfs.set_defaults(func=cmd_context_fs)

    ac = sub.add_parser("agent-commit", help="归档 agent session、生成摘要并抽取长期研究记忆")
    ac.add_argument("session", type=int)
    ac.add_argument("--keep-last", type=int, default=0)
    ac.add_argument("--reason", default="manual")
    ac.set_defaults(func=cmd_agent_commit)

    return p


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
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
