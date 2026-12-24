from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any, Dict

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, url_for

from .. import campaign as campaign_lib, capabilities, contracts, coverage as coverage_lib, db_audit as db_audit_lib, evidence as evidence_lib, game as game_lib, graph as graph_lib, health as health_lib, kb, kb_extract as kb_extract_lib, literature as literature_lib, memory as memory_lib, novelty as novelty_lib, plans as plans_lib, review as review_lib, scorecard as scorecard_lib, usage as usage_lib
from ..agent import sessions as agent_session_lib
from ..analysis.registry import methods
from ..config import ROOT, load_config
from ..db import connect, init_db, jload, query
from ..research import context as context_lib
from ..research import pipeline


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    cfg = load_config()
    configured_secret = os.environ.get("SYMAGENT_WEB_SECRET_KEY") or cfg.get("web", {}).get("secret_key")
    app.secret_key = str(configured_secret or secrets.token_hex(32))

    # Initialize schema once on startup instead of running DDL on every request.
    init_db().close()

    def get_db():
        if "db" not in g:
            g.db = connect()
        return g.db

    @app.teardown_appcontext
    def close_db(exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.template_filter("json_pretty")
    def json_pretty(value):
        import json

        return json.dumps(value, ensure_ascii=False, indent=2)

    @app.context_processor
    def inject_globals():
        return {"platform_name": cfg["platform"]["name"], "platform_version": cfg["platform"]["version"]}

    @app.route("/")
    def index():
        conn = get_db()
        stats = kb.stats(conn)
        recent = pipeline.list_experiments(conn, 6)
        task_rows = query(conn, "SELECT status, COUNT(*) AS n FROM tasks GROUP BY status")
        task_stats = {r["status"]: r["n"] for r in task_rows}
        families = query(conn, "SELECT family, COUNT(*) AS n FROM ciphers GROUP BY family ORDER BY n DESC")
        return render_template(
            "index.html",
            stats=stats,
            recent=recent,
            task_stats=task_stats,
            families=[dict(r) for r in families],
            methods=methods(),
        )

    @app.route("/ciphers")
    def ciphers():
        conn = get_db()
        rows = kb.list_ciphers(conn)
        return render_template("ciphers.html", ciphers=rows)

    @app.route("/ciphers/<slug>")
    def cipher_detail(slug: str):
        conn = get_db()
        record = kb.get_cipher(conn, slug)
        if not record:
            abort(404)
        related_standards = kb.standards_for_cipher(conn, slug, record.get("name") or slug)
        return render_template("cipher_detail.html", cipher=record, standards=related_standards)

    @app.route("/search")
    def search_page():
        conn = get_db()
        q = request.args.get("q", "").strip()
        kind = request.args.get("kind") or None
        results = kb.search(conn, q, 50, kind=kind) if q else {}
        return render_template("search.html", q=q, kind=kind, results=results)

    @app.route("/plan")
    def plan_coverage():
        path = ROOT / "docs" / "plan-coverage.md"
        if not path.exists():
            abort(404)
        return render_template("plan.html", markdown=path.read_text(encoding="utf-8"))

    @app.route("/standards")
    def standards():
        conn = get_db()
        org = request.args.get("org", "").strip()
        algorithm = request.args.get("algorithm", "").strip()
        rows = kb.list_standards(conn, organization=org or None, algorithm=algorithm or None)
        orgs = [r["organization"] for r in query(conn, "SELECT DISTINCT organization FROM standards WHERE organization IS NOT NULL ORDER BY organization")]
        return render_template(
            "standards.html",
            standards=rows,
            orgs=orgs,
            selected_org=org,
            selected_algorithm=algorithm,
        )

    @app.route("/literature")
    def literature():
        conn = get_db()
        category = request.args.get("category", "").strip()
        if category:
            papers = query(
                conn,
                "SELECT * FROM papers WHERE category=? OR subcategory=? ORDER BY category, subcategory, year",
                (category, category),
            )
        else:
            papers = query(conn, "SELECT * FROM papers ORDER BY category, subcategory, year")
        cats = query(conn, "SELECT DISTINCT category FROM papers WHERE category IS NOT NULL ORDER BY category")
        return render_template("literature.html", papers=[dict(r) for r in papers], categories=[r["category"] for r in cats], selected=category)

    @app.route("/coverage")
    def coverage_page():
        conn = get_db()
        start_year = request.args.get("start_year", 2024, type=int)
        end_year = request.args.get("end_year", type=int) or None
        include_benchmark = request.args.get("include_benchmark", "1") != "0"
        report = coverage_lib.paper_coverage(
            conn,
            start_year=start_year or 2024,
            end_year=end_year,
            include_benchmark=include_benchmark,
        )
        return render_template("coverage.html", report=report, markdown=coverage_lib.to_markdown(report))

    @app.route("/api/coverage")
    def api_coverage():
        start_year = request.args.get("start_year", 2024, type=int)
        end_year = request.args.get("end_year", type=int) or None
        return jsonify(
            coverage_lib.paper_coverage(
                get_db(),
                start_year=start_year or 2024,
                end_year=end_year,
                include_benchmark=request.args.get("include_benchmark", "1") != "0",
            )
        )

    @app.route("/literature/add", methods=["GET", "POST"])
    def literature_add():
        if request.method == "POST":
            try:
                year = int(request.form.get("year") or 0) or None
                tags = [x.strip() for x in (request.form.get("tags") or "").split(",") if x.strip()]
                entry = literature_lib.add_paper(
                    title=request.form.get("title", ""),
                    authors=request.form.get("authors", ""),
                    year=year,
                    venue=request.form.get("venue", ""),
                    url=request.form.get("url", ""),
                    category=request.form.get("category", "user"),
                    subcategory=request.form.get("subcategory", "manual"),
                    abstract=request.form.get("abstract", ""),
                    tags=tags,
                    notes=request.form.get("notes", ""),
                    status=request.form.get("status", "user"),
                )
                kb.ingest_all(get_db())
                flash(f"已添加：{entry['title']}（{entry['slug']}）", "good")
                return redirect(url_for("literature"))
            except ValueError as exc:
                flash(f"添加失败：{exc}", "warn")
        return render_template("paper_add.html", form=request.form if request.method == "POST" else {})

    @app.route("/literature/update", methods=["POST"])
    def literature_update():
        query = (request.form.get("query") or "").strip()
        source = request.form.get("source") or "both"
        try:
            limit = max(1, min(int(request.form.get("limit") or 10), 30))
        except ValueError:
            limit = 10
        report = literature_lib.auto_update(
            queries=[query] if query else None,
            limit=limit,
            sources=source,
        )
        kb.ingest_all(get_db())
        added = report.get("added") or {}
        parts = [f"{name} +{count}" for name, count in added.items() if count]
        msg = "更新完成：" + ("，".join(parts) if parts else "无新增")
        if report.get("errors"):
            msg += f"；{len(report['errors'])} 个源失败（可能是人机验证/限流）"
        flash(msg, "good" if not report.get("errors") else "warn")
        return redirect(url_for("literature"))

    @app.route("/benchmarks")
    def benchmarks():
        conn = get_db()
        cipher = request.args.get("cipher", "").strip()
        attack_type = request.args.get("type", "").strip()
        verified = request.args.get("verified", "").strip()
        sql = (
            "SELECT a.*, c.name AS cipher_name, p.title AS source_title, p.url AS source_url "
            "FROM attacks a "
            "LEFT JOIN ciphers c ON c.slug=a.cipher_slug "
            "LEFT JOIN papers p ON p.slug=a.source_slug WHERE 1=1"
        )
        params: list = []
        if cipher:
            sql += " AND a.cipher_slug=?"
            params.append(cipher)
        if attack_type:
            sql += " AND a.attack_type=?"
            params.append(attack_type)
        if verified in ("0", "1"):
            sql += " AND a.verified=?"
            params.append(int(verified))
        sql += " ORDER BY a.cipher_slug, a.attack_type, COALESCE(a.rounds_broken, a.distinguisher_rounds) DESC"
        rows = query(conn, sql, params)
        ciphers = [r["cipher_slug"] for r in query(conn, "SELECT DISTINCT cipher_slug FROM attacks ORDER BY cipher_slug")]
        types = [r["attack_type"] for r in query(conn, "SELECT DISTINCT attack_type FROM attacks ORDER BY attack_type")]
        return render_template(
            "benchmarks.html",
            attacks=[dict(r) for r in rows],
            ciphers=ciphers,
            types=types,
            selected_cipher=cipher,
            selected_type=attack_type,
            selected_verified=verified,
        )

    @app.route("/benchmarks/report")
    def benchmark_report():
        path = ROOT / "docs" / "benchmark-report.md"
        if not path.exists():
            abort(404)
        return render_template("benchmark_report.html", markdown=path.read_text(encoding="utf-8"))

    @app.route("/experiments")
    def experiments():
        conn = get_db()
        cipher = request.args.get("cipher", "").strip()
        method = request.args.get("method", "").strip()
        rows = pipeline.list_experiments(conn, 100, cipher=cipher or None, method=method or None)
        ciphers = [r["cipher_slug"] for r in query(
            conn, "SELECT DISTINCT cipher_slug FROM experiments ORDER BY cipher_slug"
        )]
        methods = [r["method"] for r in query(
            conn, "SELECT DISTINCT method FROM experiments ORDER BY method"
        )]
        return render_template("experiments.html", experiments=rows, ciphers=ciphers,
                               methods=methods, selected_cipher=cipher, selected_method=method,
                               summary=pipeline.experiment_summary(conn))

    @app.route("/experiments/<ident>")
    def experiment_detail(ident: str):
        conn = get_db()
        exp = pipeline.get_experiment(conn, ident)
        if not exp:
            abort(404)
        rows = evidence_lib.list_evidence(conn, experiment_id=int(exp["id"]))
        return render_template("experiment_detail.html", exp=exp, evidence=rows)

    @app.route("/experiments/summary.md")
    def experiment_summary_markdown():
        from flask import Response
        from ..db import utcnow
        from ..research.report import summary_markdown

        markdown = summary_markdown(pipeline.experiment_summary(get_db()), utcnow())
        return Response(markdown, mimetype="text/markdown; charset=utf-8")

    @app.route("/experiments/<ident>/review", methods=["POST"])
    def experiment_review(ident: str):
        try:
            result = review_lib.review_experiment(get_db(), ident)
            flash(f"LLM 审稿：{result.get('verdict', result.get('error', 'unknown'))}",
                  "good" if result.get("verdict") == "accept" else "warn")
            return redirect(url_for("experiment_detail", ident=ident))
        except ValueError as exc:
            flash(str(exc), "warn")
            return redirect(url_for("experiments"))

    @app.route("/experiments/<ident>/novelty", methods=["POST"])
    def experiment_novelty(ident: str):
        try:
            result = novelty_lib.scan(get_db(), ident)
            flash(
                f"重复风险：{result['novelty_risk']}；命中 {len(result['online']['hits'])} 条近期文献",
                "warn" if result["novelty_risk"] != "low" else "good",
            )
            return redirect(url_for("experiment_detail", ident=ident))
        except ValueError as exc:
            flash(str(exc), "warn")
            return redirect(url_for("experiments"))

    @app.route("/experiments/<ident>/reproduce", methods=["POST"])
    def experiment_reproduce(ident: str):
        try:
            result = pipeline.reproduction_check(get_db(), ident)
            flash(
                "复现一致" if result.get("ok") else f"复现不一致：{', '.join(result.get('mismatches') or [])}",
                "good" if result.get("ok") else "warn",
            )
            return redirect(url_for("experiment_detail", ident=result["replay_id"]))
        except ValueError as exc:
            flash(str(exc), "warn")
            return redirect(url_for("experiments"))

    @app.route("/experiments/<ident>/replay", methods=["POST"])
    def experiment_replay(ident: str):
        try:
            exp = pipeline.replay_experiment(get_db(), ident)
            flash(f"已重跑实验 #{exp['id']}：{exp['slug']}（{exp['status']}）",
                  "good" if exp.get("status") == "completed" else "warn")
            return redirect(url_for("experiment_detail", ident=exp["id"]))
        except ValueError as exc:
            flash(str(exc), "warn")
            return redirect(url_for("experiments"))

    @app.route("/experiments/<int:exp_id>/report")
    def experiment_report(exp_id: int):
        conn = get_db()
        exp = pipeline.get_experiment(conn, str(exp_id))
        if not exp or not exp.get("report_path"):
            abort(404)
        path = Path(exp["report_path"])
        if not path.exists():
            abort(404)
        return render_template("report.html", exp=exp, markdown=path.read_text(encoding="utf-8"))

    @app.route("/campaigns")
    def campaigns_page():
        rows = campaign_lib.list_campaigns()
        return render_template("campaigns.html", campaigns=rows)

    @app.route("/campaigns/<ident>/observe", methods=["POST"])
    def campaign_observe(ident: str):
        result = campaign_lib.observe(get_db(), ident)
        flash(
            result.get("state", result.get("error", "observer failed")),
            "good" if result.get("ok") else "warn",
        )
        return redirect(url_for("campaign_detail", ident=ident))

    @app.route("/campaigns/<ident>")
    def campaign_detail(ident: str):
        row = campaign_lib.get_campaign(ident)
        if not row:
            abort(404)
        campaign_plans = plans_lib.list_plans(get_db(), limit=200)
        plan_map = {p["id"]: p for p in campaign_plans}
        steps = []
        for step in row.get("steps", []):
            item = dict(step)
            item["plan"] = plan_map.get(int(step.get("plan_id")))
            steps.append(item)
        return render_template(
            "campaign_detail.html",
            campaign=row,
            steps=steps,
            tree=campaign_lib.tree(get_db(), row["slug"]),
        )

    @app.route("/plans")
    def plans_page():
        conn = get_db()
        status = request.args.get("status", "").strip()
        rows = plans_lib.list_plans(conn, status=status or None, limit=100)
        statuses = [r["status"] for r in query(
            conn, "SELECT DISTINCT status FROM plans ORDER BY status"
        )]
        return render_template("plans.html", plans=rows, statuses=statuses,
                               selected_status=status)

    @app.route("/plans/run-approved", methods=["POST"])
    def plans_run_approved():
        result = plans_lib.run_approved(get_db(), limit=5, timeout=60.0)
        flash(f"已执行 {result['ran']} 个已审批计划", "good" if result.get("ok") else "warn")
        return redirect(url_for("plans_page"))

    @app.route("/plans/<ident>")
    def plan_detail(ident: str):
        plan = plans_lib.get_plan(get_db(), ident)
        if not plan:
            abort(404)
        return render_template("plan_detail.html", plan=plan)

    @app.route("/api/plans")
    def api_plans():
        return jsonify(plans_lib.list_plans(get_db(), limit=int(request.args.get("limit", 50))))

    @app.route("/api/plans/<ident>")
    def api_plan(ident: str):
        plan = plans_lib.get_plan(get_db(), ident)
        if not plan:
            return jsonify({"error": "plan not found"}), 404
        return jsonify(plan)

    @app.route("/plans/<ident>/approve", methods=["POST"])
    def plan_approve(ident: str):
        plans_lib.approve_plan(get_db(), ident)
        flash("计划已审批", "good")
        return redirect(url_for("plan_detail", ident=ident))

    @app.route("/plans/<ident>/reject", methods=["POST"])
    def plan_reject(ident: str):
        plans_lib.reject_plan(get_db(), ident, request.form.get("reason", ""))
        flash("计划已拒绝", "warn")
        return redirect(url_for("plan_detail", ident=ident))

    @app.route("/plans/<ident>/scaffold", methods=["POST"])
    def plan_scaffold(ident: str):
        try:
            result = plans_lib.scaffold_plan(get_db(), ident)
            flash(
                f"已生成模型骨架：{result['model_path']}；可执行计划 #{result['run_plan_id']}",
                "good",
            )
        except ValueError as exc:
            flash(str(exc), "warn")
        return redirect(url_for("plan_detail", ident=ident))

    @app.route("/plans/<ident>/run", methods=["POST"])
    def plan_run(ident: str):
        try:
            result = plans_lib.run_plan(get_db(), ident, timeout=60.0)
            flash(f"计划执行：{result.get('status')}", "good" if result.get("ok") else "warn")
        except ValueError as exc:
            flash(str(exc), "warn")
        return redirect(url_for("plan_detail", ident=ident))

    @app.route("/plans/<ident>/fill", methods=["POST"])
    def plan_fill(ident: str):
        try:
            result = plans_lib.fill_plan(
                get_db(), ident, run=True, attempts=2, timeout=120.0,
                max_seconds=600.0, max_total_tokens=12000,
            )
            flash(
                f"LLM 填写：{'成功' if result.get('ok') else result.get('error', '失败')}"
                f"（tokens={result.get('spent_tokens', '-')}）",
                "good" if result.get("ok") else "warn",
            )
        except ValueError as exc:
            flash(str(exc), "warn")
        return redirect(url_for("plan_detail", ident=ident))

    @app.route("/evidence")
    def evidence_page():
        conn = get_db()
        rows = evidence_lib.list_evidence(conn, limit=int(request.args.get("limit", 100)))
        kind = request.args.get("kind", "").strip()
        if kind:
            rows = [r for r in rows if r["kind"] == kind]
        for row in rows:
            check = evidence_lib.verify_evidence(conn, int(row["id"]))
            row["verification"] = check.get("status") if check else "not_found"
            row["signature_status"] = check.get("signature_status") if check else "unknown"
        kinds = sorted({r["kind"] for r in evidence_lib.list_evidence(conn, limit=1000)})
        return render_template("evidence.html", evidence=rows, kinds=kinds, selected_kind=kind)

    @app.route("/evidence/<int:evidence_id>")
    def evidence_detail(evidence_id: int):
        row = evidence_lib.get_evidence(get_db(), evidence_id)
        if not row:
            abort(404)
        return render_template(
            "evidence_detail.html",
            evidence=row,
            payload=jload(row.get("payload_json"), {}),
            verification=evidence_lib.verify_evidence(get_db(), evidence_id),
        )

    @app.route("/api/evidence/<int:evidence_id>/verify")
    def api_evidence_verify(evidence_id: int):
        result = evidence_lib.verify_evidence(get_db(), evidence_id)
        if not result:
            return jsonify({"error": "evidence not found"}), 404
        return jsonify(result)

    @app.route("/api/evidence/manifest")
    def api_evidence_manifest():
        manifest = evidence_lib.export_manifest(
            get_db(),
            limit=int(request.args.get("limit", 1000)),
            verify=request.args.get("verify", "1") != "0",
        )
        return jsonify(manifest)

    @app.route("/usage")
    def usage_page():
        conn = get_db()
        return render_template(
            "usage.html",
            summary=usage_lib.summary(conn),
            recent=usage_lib.list_usage(conn, 50),
        )

    @app.route("/api/evidence")
    def api_evidence():
        return jsonify(
            evidence_lib.list_evidence(
                get_db(),
                experiment_id=request.args.get("experiment", type=int),
                plan_id=request.args.get("plan", type=int),
                limit=int(request.args.get("limit", 20)),
            )
        )

    @app.route("/research")
    def research_page():
        conn = get_db()
        cipher = (request.args.get("cipher") or "").strip() or None
        method = (request.args.get("method") or "").strip() or None
        goal = (request.args.get("goal") or "").strip() or None
        try:
            budget = max(3000, min(int(request.args.get("budget") or 12000), 40000))
        except ValueError:
            budget = 12000
        pack = context_lib.build(conn, cipher=cipher, method=method, goal=goal, budget_chars=budget)
        cipher = pack.get("cipher")
        method = pack.get("method")
        gap_report = graph_lib.gaps(conn, cipher=cipher) if cipher else graph_lib.gaps(conn)
        gap_item = (gap_report.get("items") or [None])[0]
        focus = graph_lib.focus(conn, f"cipher:{cipher}", depth=1, max_nodes=60) if cipher else None
        memories = memory_lib.relevant(conn, cipher, method, limit=12)
        contract = contracts.contract_for(method or "differential", cipher)
        return render_template(
            "research.html",
            pack=pack,
            cipher=cipher,
            method=method or "",
            goal=goal or "",
            budget=budget,
            gap_report=gap_report,
            gap_item=gap_item,
            focus=focus,
            focus_text=graph_lib.focus_text(focus) if focus else "",
            memories=memories,
            contract=contract,
            memory_stats=memory_lib.stats(conn),
        )

    @app.route("/api/research/context")
    def api_research_context():
        conn = get_db()
        pack = context_lib.build(
            conn,
            cipher=request.args.get("cipher"),
            method=request.args.get("method"),
            goal=request.args.get("goal"),
            budget_chars=int(request.args.get("budget", 12000)),
        )
        return jsonify(pack)

    @app.route("/api/graph")
    def api_graph():
        conn = get_db()
        focus = request.args.get("focus")
        if focus:
            return jsonify(graph_lib.focus(
                conn, focus,
                depth=int(request.args.get("depth", 2)),
                max_nodes=int(request.args.get("max_nodes", 100)),
                include_evidence=request.args.get("evidence", "0") == "1",
            ))
        return jsonify(graph_lib.build_dict(conn, include_evidence=request.args.get("evidence", "0") == "1"))

    @app.route("/api/graph/gaps")
    def api_graph_gaps():
        return jsonify(graph_lib.gaps(get_db(), cipher=request.args.get("cipher")))

    @app.route("/api/scorecard")
    def api_scorecard():
        return jsonify(scorecard_lib.build(get_db()))

    @app.route("/api/memory")
    def api_memory():
        return jsonify(memory_lib.list_memory(
            get_db(),
            cipher=request.args.get("cipher"),
            method=request.args.get("method"),
            kind=request.args.get("kind"),
            limit=int(request.args.get("limit", 50)),
        ))

    @app.route("/api/memory/sync", methods=["POST"])
    def api_memory_sync():
        conn = get_db()
        return jsonify({
            "experiments": memory_lib.sync_experiments(conn),
            "plans": memory_lib.sync_plans(conn),
            "stats": memory_lib.stats(conn),
        })

    @app.route("/api/contract/<ident>")
    def api_contract(ident: str):
        try:
            return jsonify(contracts.check_experiment(get_db(), ident))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404

    @app.route("/api/graph/mermaid")
    def api_graph_mermaid():
        result = graph_lib.focus(
            get_db(),
            request.args.get("focus", ""),
            depth=int(request.args.get("depth", 2)),
            max_nodes=int(request.args.get("max_nodes", 80)),
        )
        from flask import Response

        return Response(graph_lib.to_mermaid(result), mimetype="text/plain; charset=utf-8")

    @app.route("/candidates")
    def candidates_page():
        status = (request.args.get("status") or "").strip() or None
        rows = kb_extract_lib.list_candidates(status=status)
        all_rows = kb_extract_lib.list_candidates()
        counts: Dict[str, int] = {}
        for row in all_rows:
            key = str(row.get("review_status") or "unknown")
            counts[key] = counts.get(key, 0) + 1
        return render_template("candidates.html", candidates=rows, counts=counts,
                               selected_status=status or "", total=len(all_rows))

    @app.route("/candidates/<candidate_id>/<action>", methods=["POST"])
    def candidate_review(candidate_id: str, action: str):
        if action not in ("promote", "reject"):
            abort(404)
        try:
            result = kb_extract_lib.review_candidate(
                candidate_id, action, note=request.form.get("reason", "")
            )
            flash(
                f"候选 {candidate_id} 已{'提升（仍 verified=false）' if action == 'promote' else '拒绝'}",
                "good" if action == "promote" else "warn",
            )
            if action == "promote":
                flash("已写入 kb/benchmarks/promoted.yaml；核对原文后再改 verified 并 ingest。", "warn")
        except ValueError as exc:
            flash(str(exc), "warn")
        return redirect(url_for("candidates_page"))

    @app.route("/eval")
    def eval_page():
        docs = {}
        for key, name in (
            ("offline", "agent-eval-offline.md"),
            ("live", "agent-eval-live.md"),
            ("scorecard", "scorecard.md"),
        ):
            path = ROOT / "docs" / name
            docs[key] = path.read_text(encoding="utf-8") if path.exists() else "尚未生成。"
        return render_template("eval.html", docs=docs)

    @app.route("/scorecard")
    def scorecard_page():
        path = ROOT / "docs" / "scorecard.md"
        if not path.exists():
            abort(404)
        return render_template("scorecard.html", markdown=path.read_text(encoding="utf-8"))

    @app.route("/games")
    def games_page():
        rows = game_lib.list_sessions(get_db(), limit=50)
        return render_template("games.html", sessions=rows)

    @app.route("/games/start", methods=["POST"])
    def game_start_page():
        try:
            rounds = max(1, min(int(request.form.get("rounds") or 4), 32))
            budget = max(0, min(int(request.form.get("budget") or 2000), 100000))
            samples = max(1000, min(int(request.form.get("samples") or 30000), 500000))
            threshold = request.form.get("threshold")
            key_bits = request.form.get("key_bits")
            result = game_lib.start(
                get_db(),
                game_type=request.form.get("game") or "differential",
                cipher=request.form.get("cipher") or "gift",
                rounds=rounds,
                variant=request.form.get("variant") or None,
                key_bits=int(key_bits) if key_bits else None,
                trials=max(1, min(int(request.form.get("trials") or 20), 200)),
                query_budget=budget, samples=samples,
                threshold_log2=float(threshold) if threshold else None,
            )
            flash(f"挑战 #{result['id']} 已创建：GIFT-64 / {rounds} 轮，阈值 2^{result['threshold_log2']}",
                  "good")
        except (ValueError, TypeError) as exc:
            flash(f"创建失败：{exc}", "warn")
        return redirect(url_for("games_page"))

    @app.route("/api/games")
    def api_games():
        return jsonify(game_lib.list_sessions(
            get_db(), limit=int(request.args.get("limit", 50)),
            status=request.args.get("status"),
        ))

    @app.route("/agent-sessions")
    def agent_sessions_page():
        status = (request.args.get("status") or "").strip() or None
        rows = agent_session_lib.list_sessions(get_db(), limit=100, status=status)
        return render_template("agent_sessions.html", sessions=rows, selected_status=status or "")

    @app.route("/agent-sessions/<int:session_id>")
    def agent_session_detail(session_id: int):
        row = agent_session_lib.get(get_db(), session_id)
        if not row:
            abort(404)
        return render_template("agent_session_detail.html", session=row)

    @app.route("/api/agent-sessions")
    def api_agent_sessions():
        return jsonify(agent_session_lib.list_sessions(
            get_db(), limit=int(request.args.get("limit", 50)),
            status=request.args.get("status"),
        ))

    @app.route("/api/agent-sessions/<int:session_id>")
    def api_agent_session(session_id: int):
        row = agent_session_lib.get(get_db(), session_id)
        if not row:
            return jsonify({"error": "agent session not found"}), 404
        return jsonify(row)

    @app.route("/tasks")
    def tasks():
        conn = get_db()
        rows = [dict(r) for r in query(conn, "SELECT * FROM tasks ORDER BY module, priority, slug")]
        grouped: Dict[str, list] = {}
        for row in rows:
            grouped.setdefault(row.get("module") or "other", []).append(row)
        return render_template("tasks.html", grouped=grouped, total=len(rows))

    @app.route("/validation")
    def validation_page():
        report = health_lib.report(get_db())
        return render_template("validation.html", report=report)

    @app.route("/api/validation")
    def api_validation():
        return jsonify(health_lib.report(get_db()))

    @app.route("/db-audit")
    def db_audit_page():
        report = db_audit_lib.audit(get_db())
        return render_template("db_audit.html", report=report)

    @app.route("/api/db-audit")
    def api_db_audit():
        return jsonify(db_audit_lib.audit(get_db()))

    @app.route("/db-audit/fix", methods=["POST"])
    def db_audit_fix():
        result = db_audit_lib.apply_safe_fixes(
            get_db(),
            fix_stale=request.form.get("fix_stale") == "1",
            fix_fts=request.form.get("fix_fts") == "1",
            optimize=True,
        )
        flash(f"数据库维护完成：{result}", "good")
        return redirect(url_for("db_audit_page"))

    @app.route("/api/stats")
    def api_stats():
        return jsonify(kb.stats(get_db()))

    @app.route("/api/capabilities")
    def api_capabilities():
        return jsonify({
            "capabilities": capabilities.matrix(),
            "plan_types": capabilities.supported_plan_types(),
        })

    @app.route("/api/usage")
    def api_usage():
        return jsonify(usage_lib.summary(get_db(), since=request.args.get("since")))

    @app.route("/api/ciphers")
    def api_ciphers():
        return jsonify(kb.list_ciphers(get_db()))

    @app.route("/api/experiments")
    def api_experiments():
        return jsonify(pipeline.list_experiments(
            get_db(),
            int(request.args.get("limit", 20)),
            cipher=request.args.get("cipher"),
            method=request.args.get("method"),
            status=request.args.get("status"),
        ))

    @app.route("/api/experiments/summary")
    def api_experiment_summary():
        return jsonify(pipeline.experiment_summary(get_db()))

    @app.route("/api/search")
    def api_search():
        q = request.args.get("q", "").strip()
        if not q:
            return jsonify({"error": "missing q"}), 400
        return jsonify(kb.search(get_db(), q))

    @app.route("/health")
    def health():
        return jsonify({"ok": True, "platform": cfg["platform"]["name"]})

    @app.route("/api/live-memory")
    def api_live_memory():
        from .. import live_memory
        from ..config import WORKSPACE_DIR
        workspace = request.args.get("workspace") or str(WORKSPACE_DIR)
        isolation = request.args.get("isolation") or "standard"
        return jsonify({
            "status": live_memory.memory_status(workspace),
            "injection": live_memory.memory_injection(workspace, isolation_mode=isolation),
        })

    @app.route("/api/library/documents")
    def api_library_documents():
        from .. import library as pdf_library
        return jsonify({"documents": pdf_library.list_documents(
            get_db(), topic=request.args.get("topic") or None,
            limit=int(request.args.get("limit", 100)),
        )})

    @app.route("/api/library/search")
    def api_library_search():
        from .. import library as pdf_library
        q = request.args.get("q", "").strip()
        if not q:
            return jsonify({"error": "missing q"}), 400
        doc_id = request.args.get("doc_id")
        return jsonify({"hits": pdf_library.search_pages(
            get_db(), q, doc_id=int(doc_id) if doc_id else None,
            limit=int(request.args.get("limit", 20)),
            approved_only=request.args.get("approved_only") in ("1", "true", "yes"),
        )})

    @app.route("/api/library/read")
    def api_library_read():
        from .. import library as pdf_library
        doc_id = request.args.get("doc_id")
        if not doc_id:
            return jsonify({"error": "missing doc_id"}), 400
        return jsonify(pdf_library.read_pages(
            get_db(), int(doc_id),
            page_start=int(request.args.get("page_start", 1)),
            page_end=int(request.args["page_end"]) if request.args.get("page_end") else None,
            max_chars=int(request.args.get("max_chars", 12000)),
        ))

    @app.route("/api/knowledge-cards")
    def api_knowledge_cards():
        from .. import library as pdf_library
        return jsonify({"cards": pdf_library.list_cards(
            get_db(), status=request.args.get("status") or None,
            topic=request.args.get("topic") or None,
            limit=int(request.args.get("limit", 50)),
        )})

    @app.route("/api/library/cards/review", methods=["POST"])
    def api_review_card():
        from .. import library as pdf_library
        body = request.get_json(silent=True) or {}
        try:
            result = pdf_library.review_card(
                get_db(), str(body.get("card_key") or ""), str(body.get("decision") or ""),
                reviewer=str(body.get("reviewer") or "web"), note=str(body.get("note") or ""),
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify(result), (200 if result.get("ok") else 404)

    @app.route("/api/challenges")
    def api_challenges():
        from .. import oracle as oracle_lib
        rows = []
        for item in oracle_lib.list_challenges():
            status = oracle_lib.challenge_status(item)
            rows.append({
                "challenge_id": item.get("challenge_id"),
                "title": item.get("title"),
                "specification_markdown": item.get("specification_markdown"),
                "require_independent_review": bool(item.get("require_independent_review", False)),
                "oracle_valid": status["ok"],
            })
        return jsonify({"challenges": rows})

    @app.route("/api/challenges/verify", methods=["POST"])
    def api_challenge_verify():
        from .. import oracle as oracle_lib
        body = request.get_json(silent=True) or {}
        return jsonify(oracle_lib.verify_oracle(
            get_db(), str(body.get("challenge_id") or ""), body.get("witness") or {},
            author=str(body.get("author") or "web"),
        ))

    @app.route("/api/challenges/review", methods=["POST"])
    def api_challenge_review():
        from .. import oracle as oracle_lib
        body = request.get_json(silent=True) or {}
        return jsonify(oracle_lib.submit_review(
            get_db(), str(body.get("challenge_id") or ""), body.get("witness") or {},
            str(body.get("reasoning") or ""), reviewer=str(body.get("reviewer") or "web"),
        ))

    @app.route("/api/challenges/gate")
    def api_challenge_gate():
        from .. import oracle as oracle_lib
        cid = request.args.get("challenge_id") or ""
        return jsonify(oracle_lib.gate_status(get_db(), cid))

    @app.route("/api/compute-jobs")
    def api_compute_jobs():
        from ..agent.tools import get_compute_manager
        manager = get_compute_manager()
        return jsonify({"jobs": manager.list(
            get_db(), limit=int(request.args.get("limit", 20)),
            status=request.args.get("status") or None,
        )})

    @app.route("/api/compute-jobs/submit", methods=["POST"])
    def api_compute_submit():
        from ..agent.tools import get_compute_manager
        body = request.get_json(silent=True) or {}
        try:
            job = get_compute_manager().submit(
                get_db(), str(body.get("code") or ""),
                timeout_seconds=float(body.get("timeout_seconds", 120)),
                requested_by="web",
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "job": job})

    @app.route("/api/compute-jobs/<int:job_id>/cancel", methods=["POST"])
    def api_compute_cancel(job_id: int):
        from ..agent.tools import get_compute_manager
        return jsonify(get_compute_manager().cancel(get_db(), job_id))

    @app.route("/api/context/ls")
    def api_context_ls():
        from .. import context_fs
        return jsonify(context_fs.list_dir(
            get_db(), request.args.get("uri") or "",
            limit=int(request.args.get("limit", 200)),
        ))

    @app.route("/api/context/tree")
    def api_context_tree():
        from .. import context_fs
        return jsonify(context_fs.tree(
            get_db(), request.args.get("uri") or "",
            depth=int(request.args.get("depth", 2)),
            limit=int(request.args.get("limit", 200)),
        ))

    @app.route("/api/context/read")
    def api_context_read():
        from .. import context_fs
        uri = request.args.get("uri") or ""
        if not uri:
            return jsonify({"error": "missing uri"}), 400
        return jsonify(context_fs.read(
            get_db(), uri, level=int(request.args.get("level", 2)),
            max_chars=int(request.args.get("max_chars", 12000)),
            page_start=int(request.args["page_start"]) if request.args.get("page_start") else None,
            page_end=int(request.args["page_end"]) if request.args.get("page_end") else None,
        ))

    @app.route("/api/context/find")
    def api_context_find():
        from .. import context_fs
        q = request.args.get("q", "").strip()
        if not q:
            return jsonify({"error": "missing q"}), 400
        level = request.args.get("level")
        return jsonify(context_fs.find(
            get_db(), q, target_uri=request.args.get("target_uri") or "",
            level=int(level) if level not in (None, "") else None,
            limit=int(request.args.get("limit", 10)),
        ))

    @app.route("/api/retrieval-traces")
    def api_retrieval_traces():
        from .. import context_fs
        return jsonify({"traces": context_fs.list_traces(
            get_db(), limit=int(request.args.get("limit", 20)),
        )})

    @app.route("/api/skills")
    def api_skills():
        from .. import skills as skills_lib
        q = request.args.get("q")
        rows = (skills_lib.find_skills(q, role=request.args.get("role") or None)
                if q else skills_lib.list_skills(role=request.args.get("role") or None))
        return jsonify({"skills": rows})

    @app.route("/api/skills/<name>")
    def api_skill_detail(name: str):
        from .. import skills as skills_lib
        skill = skills_lib.get_skill(name, role=request.args.get("role") or None)
        return (jsonify(skill), 200) if skill else (jsonify({"error": "not found"}), 404)

    @app.route("/api/agent-sessions/<int:session_id>/commit", methods=["POST"])
    def api_commit_agent_session(session_id: int):
        from .. import session_memory
        body = request.get_json(silent=True) or {}
        return jsonify(session_memory.commit_session(
            get_db(), session_id, keep_last=int(body.get("keep_last", 0)),
            reason=str(body.get("reason") or "web"),
        ))

    return app


def run_server(host: str = "127.0.0.1", port: int = 8000, debug: bool = False) -> None:
    app = create_app()
    print(f"SymAgent dashboard: http://{host}:{port}")
    app.run(host=host, port=port, debug=debug, use_reloader=False)
