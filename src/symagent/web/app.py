from __future__ import annotations

import hmac
import json
import os
import re
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

from flask import Flask, Response, abort, flash, g, jsonify, make_response, redirect, render_template, request, url_for

from .. import blind_review as blind_review_lib, campaign as campaign_lib, capabilities, contracts, copilot as copilot_lib, coverage as coverage_lib, db_audit as db_audit_lib, evidence as evidence_lib, game as game_lib, graph as graph_lib, health as health_lib, kb, kb_extract as kb_extract_lib, library as library_lib, literature as literature_lib, living_memory as living_memory_lib, long_horizon as long_horizon_lib, memory as memory_lib, novelty as novelty_lib, plans as plans_lib, review as review_lib, roles as roles_lib, scorecard as scorecard_lib, team as team_lib, usage as usage_lib, web_console as web_console_lib, web_jobs as web_jobs_lib
from .. import skills as skills_lib
from ..agent import sessions as agent_session_lib
from ..analysis import paper_repro_suite
from ..analysis.registry import methods
from ..config import DB_PATH, ROOT, load_config
from ..db import connect, init_db, jload, query
from ..research import context as context_lib
from ..research import pipeline


from . import explorer_cache as _ecache

# Module-level caches for deterministic math explorers & DB-mtime-keyed audits/graphs
# Deterministic explorer matrices depend only on immutable cipher definitions, while
# DB-backed caches key on (db_file, st_size, st_mtime_ns) so isolated test DBs or
# re-ingests never serve stale data.
_PAPER_GRAPH_CACHE: Dict[str, Any] = {}
_DB_AUDIT_CACHE: Dict[str, Any] = {}
_SBOX_EXPLORER_CACHE: Dict[str, Any] = {}
_TWEAKEY_EXPLORER_CACHE: Dict[int, Dict[str, Any]] = {}
_ARX_EXPLORER_CACHE: Dict[str, Any] = {}
_IMPOSSIBLE_ZC_CACHE: Dict[str, Any] = {}


def _sqlite_cache_key(conn) -> tuple[str, int, int] | None:
    try:
        db_file = conn.execute("PRAGMA database_list").fetchone()[2] or ""
        if not db_file:
            return None
        p = Path(db_file)
        if not p.exists():
            return None
        st = p.stat()
        return (str(p.resolve()), st.st_size, st.st_mtime_ns)
    except Exception:
        return None


def create_app(db_path: Path | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    cfg = load_config()
    app.secret_key = str(cfg.get("web", {}).get("secret_key") or "symagent-local")

    def get_db():
        if "db" not in g:
            g.db = init_db(db_path) if db_path is not None else init_db()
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

    _dash_cache: Dict[str, Any] = {}
    _live_counts_cache: Dict[str, Any] = {}

    def _db_state_sig(conn) -> tuple:
        st = kb.stats(conn)
        return (
            int(st.get("ciphers") or 0),
            int(st.get("attacks") or 0),
            int(st.get("papers") or 0),
            int(st.get("standards") or 0),
            int(st.get("experiments") or 0),
            int(st.get("runs") or 0),
            int(st.get("skills") or 0),
            int(st.get("method_cards") or 0),
        )

    @app.context_processor
    def inject_globals():
        counts = {"ciphers": 380, "attacks": 832, "papers": 1050, "standards": 275, "vectors": 822, "kr_ciphers": 36, "spn_ciphers": 24, "dag_presets": 52}
        try:
            conn = get_db()
            st = kb.stats(conn)
            from ..analysis import cipher_ir as _cir, key_recovery_stitcher as _krs, spn_ciphers as _spnc
            counts = {
                "ciphers": int(st.get("ciphers") or 0),
                "attacks": int(st.get("attacks") or 0),
                "papers": int(st.get("papers") or 0),
                "standards": int(st.get("standards") or 0),
                "vectors": int(st.get("verified_vectors") or st.get("test_vectors") or 0),
                "kr_ciphers": len(_krs.ALL_STITCH_CIPHERS),
                "spn_ciphers": len(_spnc.ALL_SPN_SPECS),
                "dag_presets": len(_cir.list_preset_dags()),
            }
        except Exception:
            pass
        return {
            "platform_name": cfg["platform"]["name"],
            "platform_version": cfg["platform"]["version"],
            "live_counts": counts,
        }

    def _dashboard_analytics(conn) -> Dict[str, Any]:
        import time as _time

        sig = _db_state_sig(conn)
        now = _time.monotonic()
        cached = _dash_cache.get("v")
        if cached and cached[0] == sig and (now - cached[1]) < 30.0:
            return cached[2]
        fam_rows = [dict(r) for r in query(conn, "SELECT family, COUNT(*) AS n FROM ciphers GROUP BY family ORDER BY n DESC")]
        yr_rows = [
            dict(r)
            for r in query(
                conn,
                "SELECT year, COUNT(*) AS n FROM papers WHERE year BETWEEN 2019 AND 2026 GROUP BY year ORDER BY year",
            )
        ]
        atk_rows = [
            dict(r)
            for r in query(
                conn,
                "SELECT attack_type, COUNT(*) AS n FROM attacks GROUP BY attack_type ORDER BY n DESC LIMIT 8",
            )
        ]
        mc_rows = [
            dict(r)
            for r in query(
                conn,
                "SELECT category, COUNT(*) AS n FROM method_cards GROUP BY category ORDER BY category",
            )
        ]
        sc = scorecard_lib.build(conn, include_graph=False)
        res = {
            "families": fam_rows,
            "paper_years": yr_rows,
            "attack_types": atk_rows,
            "method_cards_by_category": mc_rows,
            "scorecard": sc.get("scores") or {},
        }
        _dash_cache["v"] = (sig, now, res)
        return res

    def _live_counts(conn) -> Dict[str, int]:
        import time as _time

        sig = _db_state_sig(conn)
        now = _time.monotonic()
        cached = _live_counts_cache.get("v")
        if cached and cached[0] == sig and (now - cached[1]) < 30.0:
            return dict(cached[2])

        from ..agent import tools as agent_tools
        from ..analysis import cipher_ir, sbox_analyzer, spn_ciphers

        st = kb.stats(conn)
        mc_row = query(conn, "SELECT COUNT(*) AS n FROM method_cards")
        mc_impl = query(conn, "SELECT COUNT(*) AS n FROM method_cards WHERE status='implemented'")
        skills_n = int(st.get("skills") or 0)
        if skills_n <= 0:
            skills_n = len(skills_lib.list_skills())
        out = {
            "ciphers": int(st.get("ciphers") or 0),
            "verified_vectors": int(st.get("verified_vectors") or 0),
            "papers": int(st.get("papers") or 0),
            "standards": int(st.get("standards") or 0),
            "attacks": int(st.get("attacks") or 0),
            "method_cards": int(mc_row[0]["n"]) if mc_row else 0,
            "method_cards_implemented": int(mc_impl[0]["n"]) if mc_impl else 0,
            "repro_total": len(paper_repro_suite.list_reproductions()),
            "skills_total": skills_n,
            "tools_total": len(agent_tools.TOOL_SCHEMAS),
            "spn_total": len(spn_ciphers.ALL_SPN_SPECS),
            "dag_total": len(cipher_ir.list_preset_dags()),
            "sbox4_total": len(web_console_lib._sbox_registry()),
            "sbox8_total": len(sbox_analyzer.builtin_8bit_sboxes()),
        }
        _live_counts_cache["v"] = (sig, now, out)
        return dict(out)

    @app.before_request
    def _security_guard():
        # 1. Optional server/LAN deployment authentication via SYMAGENT_WEB_TOKEN
        #    (off by default for localhost zero-friction usage; set env var to enforce).
        expected = (os.environ.get("SYMAGENT_WEB_TOKEN") or str((cfg.get("web") or {}).get("auth_token") or "")).strip()
        path = request.path or "/"
        if expected:
            if path not in ("/login", "/logout", "/api/health") and not path.startswith("/static/"):
                auth_hdr = (request.headers.get("Authorization") or "").strip()
                bearer = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
                supplied = (
                    bearer
                    or (request.headers.get("X-SymAgent-Token") or "").strip()
                    or (request.cookies.get("symagent_token") or "").strip()
                )
                if not supplied or not hmac.compare_digest(supplied, expected):
                    if path.startswith("/api/"):
                        return jsonify({"ok": False, "error": "unauthorized: set Bearer token or X-SymAgent-Token"}), 401
                    return redirect(url_for("login_page", next=request.full_path))

        # 2. Cross-origin CSRF guard on mutating API routes when browser Origin header is present
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and path.startswith("/api/"):
            origin = (request.headers.get("Origin") or "").strip()
            if origin:
                orig_host = urlparse(origin).netloc.lower()
                req_host = (request.host or "").lower()
                if orig_host and req_host and orig_host != req_host:
                    return jsonify({"ok": False, "error": f"cross-origin request blocked ({orig_host} != {req_host})"}), 403

    @app.route("/login", methods=["GET", "POST"])
    def login_page():
        expected = (os.environ.get("SYMAGENT_WEB_TOKEN") or str((cfg.get("web") or {}).get("auth_token") or "")).strip()
        if not expected:
            return redirect(url_for("index"))
        err = ""
        if request.method == "POST":
            tok = (request.form.get("token") or "").strip()
            if tok and hmac.compare_digest(tok, expected):
                nxt = (request.form.get("next") or "/").strip()
                if not nxt.startswith("/") or nxt.startswith("//"):
                    nxt = "/"
                resp = make_response(redirect(nxt))
                resp.set_cookie("symagent_token", tok, httponly=True, samesite="Lax")
                return resp
            err = "访问口令无效，请核对 SYMAGENT_WEB_TOKEN。"
        nxt_q = request.args.get("next") or "/"
        html = (
            "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'><title>SymAgent 登录</title>"
            "<style>body{background:#0b1220;color:#e2e8f0;font-family:sans-serif;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}"
            ".box{background:#111c30;border:1px solid #243554;border-radius:10px;padding:28px;width:360px}"
            "input,button{width:100%;box-sizing:border-box;padding:10px;margin-top:10px;border-radius:6px;border:1px solid #334155}"
            "input{background:#0b1220;color:#f8fafc}button{background:#38bdf8;color:#0b1220;font-weight:bold;border:none;cursor:pointer}</style>"
            "</head><body><div class='box'><h2>🔐 SymAgent 访问鉴权</h2>"
            "<p style='font-size:0.88rem;color:#94a3b8'>当前实例已开启 <code>SYMAGENT_WEB_TOKEN</code> 保护。</p>"
            + (f"<p style='color:#f87171;font-size:0.86rem'>{err}</p>" if err else "")
            + f"<form method='post'><input type='hidden' name='next' value='{nxt_q}'>"
            "<input type='password' name='token' placeholder='输入访问口令 (SYMAGENT_WEB_TOKEN)' autofocus required>"
            "<button type='submit'>解锁进入</button></form></div></body></html>"
        )
        return Response(html, mimetype="text/html")

    @app.route("/logout")
    def logout_page():
        resp = make_response(redirect(url_for("login_page")))
        resp.delete_cookie("symagent_token")
        return resp

    @app.route("/api/health")
    def api_health():
        return jsonify({
            "ok": True,
            "platform": cfg["platform"]["name"],
            "version": cfg["platform"]["version"],
            "auth_enabled": bool((os.environ.get("SYMAGENT_WEB_TOKEN") or str((cfg.get("web") or {}).get("auth_token") or "")).strip()),
        })

    @app.route("/api/quick-jump")
    def api_quick_jump():
        """Global Ctrl+K command palette search across pages, projects, 380 ciphers (with alias resolution), and 1,050 papers."""
        q = (request.args.get("q") or "").strip()
        ql = q.lower()
        conn = get_db()
        pages = [
            {"title": "🤖 一键全自动密码分析 (/auto-analyze)", "url": "/auto-analyze", "kind": "page", "desc": "输入算法名/中文简称/标准号，自动匹配求解器、校验 KAT/雪崩并生成废弃迁移建议"},
            {"title": "📰 每日科研简报与批量合规审计 (/briefing)", "url": "/briefing", "kind": "page", "desc": "380 算法定位健康全景、前沿热点切入点、废弃迁移警戒与一键批量合规审计（CSV/MD）"},
            {"title": "✨ 智能副驾 Copilot", "url": "/copilot", "kind": "page", "desc": "DeepSeek R1/V3 混合编排 · 多轮续聊 · 内联 SVG/TikZ"},
            {"title": "🏛️ AI 自主科研团队统筹台 (/director)", "url": "/director", "kind": "page", "desc": "只需提一个主题：AI 首席研究员自主查重、动态组建研究员、分配任务并统筹管理"},
            {"title": "📁 科研课题项目工作台 (/projects)", "url": "/projects", "kind": "page", "desc": "聚合 AI 团队运行、查重、监控与算法并一键导出 SHA-256 科研交付包 (.zip)"},
            {"title": "📚 自动化多论文综述与 LaTeX 对比表 (/lit-review)", "url": "/lit-review", "kind": "page", "desc": "生成带 1-to-1 对齐 BibTeX 与 Overleaf booktabs 表的 Related Work"},
            {"title": "🧭 研究查重与价值雷达 (/research-gate)", "url": "/research-gate", "kind": "page", "desc": "立项前自主查资料（本地 KB + 5 源在线文献 + GRAVEYARD）判断有没有人做过、值不值得做"},
            {"title": "🧬 自定义密码零代码体检 (Designer)", "url": "/designer", "kind": "page", "desc": "4 架构（SPN4/ARX/Feistel/8-bit S 盒）一键 S 盒/雪崩/CP-SAT/TikZ 体检"},
            {"title": "🔑 自动化密钥恢复缝合 & BCT/DLCT 三明治实验室", "url": "/key-recovery-lab", "kind": "page", "desc": "36 算法（全 24 SPN）× 3 范式 + 精确 BCT/DLCT 三明治 + SVG/TikZ 论文图"},
            {"title": "⚡ 380 算法实时加解密与雪崩调试器 (/playground)", "url": "/playground", "kind": "page", "desc": "零配置运行全库 380 参考实现、KAT 自动载入、加解密往返与单比特翻转 SAC 雪崩热区"},
            {"title": "📊 一键密码组合安全评估与标准选型 (/portfolio)", "url": "/portfolio", "kind": "page", "desc": "NIST LWC / 国密 GM / ZK / 后量子 256-bit / 5G 等 8 大组合与自定义列表审计（CSV/LaTeX）"},
            {"title": "⚙️ 模型与系统配置中心 (/settings)", "url": "/settings", "kind": "page", "desc": "DeepSeek 路由、Failover 容灾链、连通性测试"},
            {"title": "👥 多角色研究团队 (/team)", "url": "/team", "kind": "page", "desc": "立项前自动查重预审 + SSE 实时多角色协同与失败单步重试"},
            {"title": "📚 全文 PDF 文献库 (/library)", "url": "/library", "kind": "page", "desc": "拖放 PDF 上传、知识卡蒸馏、攻击轮数 KB Diff 抽取"},
            {"title": "🧮 ZK 素域 Gröbner / CICO 实验室", "url": "/zk-algebraic-lab", "kind": "page", "desc": "MiMC / Poseidon2 / Anemoi 素域求根与复杂度"},
            {"title": "🧪 SymAgent-Eval-40 消融评测", "url": "/eval-bench", "kind": "page", "desc": "Config A/B/C 40 题对照与 --live-llm 评测"},
            {"title": "📊 科学基准证据报告", "url": "/benchmarks-report", "kind": "page", "desc": "21 项全核验基准报告"},
            {"title": "⚔️ 全算法攻击轮数总览", "url": "/attack-rounds", "kind": "page", "desc": "全库算法最优轮数、安全裕度分布图与已核验攻击基准"},
            {"title": "🔥 家族 × 攻击方法安全热力图 (/heatmap)", "url": "/heatmap", "kind": "page", "desc": "跨密码家族 × 10 大攻击方法覆盖度与安全裕度矩阵（支持 CSV/LaTeX 导出）"},
            {"title": "🎯 数据库审计与空白猎手 (/db-audit)", "url": "/db-audit", "kind": "page", "desc": "100% KB 就绪度评分卡导出（MD/LaTeX）与研究空白自动扫描"},
            {"title": "🕸️ 全平台知识图谱", "url": "/graph", "kind": "page", "desc": "0 孤立节点算法-文献-攻击关联图"},
            {"title": "📊 LLM 用量、预算上限与缓存监控", "url": "/usage", "kind": "page", "desc": "DeepSeek 预算熔断护栏、KV 缓存命中率与 AI 团队成本模拟器"},
            {"title": "🏆 工程就绪度评分卡 (/scorecard)", "url": "/scorecard", "kind": "page", "desc": "KB 100% 就绪度 / 证据链 / 广度 / 自主闭环实时拆解 + 一键基线核验与 LaTeX 导出"},
            {"title": "📦 下载论文/毕设附录包 (.zip)", "url": "/api/export/thesis-pack.zip", "kind": "page", "desc": "LaTeX 表格 + SVG/TikZ 图 + 1,050 BibTeX + SHA-256"},
        ]
        matched_pages = [
            p for p in pages
            if not ql or ql in p["title"].lower() or ql in p["desc"].lower() or ql in p["url"].lower()
        ][:8]
        from .. import activity as activity_lib
        from .. import projects as _proj_lib

        bm_items = [
            {
                "title": f"⭐ {b['title']}",
                "url": b["url"],
                "kind": "bookmark",
                "desc": f"我的收藏 ({b['kind']})" + (f" · {b['note']}" if b.get("note") else ""),
            }
            for b in activity_lib.list_bookmarks(conn, limit=8)
            if not ql or ql in b["title"].lower() or ql in b["item_key"].lower()
        ]
        proj_items = [
            {
                "title": f"📁 课题 #{p['id']} · {p['title']}",
                "url": f"/projects/{p['id']}",
                "kind": "project",
                "desc": f"科研课题 ({p['status']} · 就绪度 {p['readiness']['readiness_pct']}%) · {p['target_ciphers'] or '-'}",
            }
            for p in _proj_lib.list_projects(conn, limit=12)
            if not ql or ql in p["title"].lower() or ql in str(p.get("target_ciphers") or "").lower()
        ]
        items = list(bm_items[:4]) + list(proj_items[:3]) + list(matched_pages)
        if ql:
            from .. import kb_dispatch as _kbd, lifecycle as _lc

            seen_c_slugs = set()
            resolved_q = _kbd.resolve_cipher_slug(conn, q)
            if resolved_q.get("ok") and float(resolved_q.get("confidence") or 0) >= 0.85:
                rsl = str(resolved_q["slug"])
                seen_c_slugs.add(rsl)
                items.insert(0, {
                    "title": f"🎯 {resolved_q['name']} ({rsl}) · {resolved_q['lifecycle_badge']}",
                    "url": f"/ciphers/{rsl}",
                    "kind": "cipher",
                    "desc": f"别名智能解析（{q} → {rsl}）· {resolved_q.get('family') or '-'} · 一键查看详情与自动分析",
                })
                items.insert(1, {
                    "title": f"🤖 一键全自动分析：{resolved_q['name']} ({rsl})",
                    "url": f"/auto-analyze?cipher={rsl}",
                    "kind": "auto_analyze",
                    "desc": "自动编排 KAT / 雪崩 / 全部适用求解器与废弃迁移建议",
                })

            c_rows = query(
                conn,
                "SELECT slug, name, family, block_bits, rounds, lifecycle_status, lifecycle_note, year FROM ciphers "
                "WHERE lower(slug) LIKE ? OR lower(name) LIKE ? OR lower(family) LIKE ? "
                "OR lower(COALESCE(lifecycle_status,'')) LIKE ? OR lower(COALESCE(lifecycle_note,'')) LIKE ? "
                "ORDER BY CASE WHEN lower(slug)=? THEN 0 WHEN lower(slug) LIKE ? THEN 1 ELSE 2 END, name LIMIT 8",
                (f"%{ql}%", f"%{ql}%", f"%{ql}%", f"%{ql}%", f"%{ql}%", ql, f"{ql}%"),
            )
            for r in c_rows:
                if r["slug"] in seen_c_slugs:
                    continue
                seen_c_slugs.add(r["slug"])
                enr = _lc.enrich_cipher_row(dict(r))
                items.append({
                    "title": f"🔐 {r['name']} ({r['slug']}) · {enr['lifecycle_badge']}",
                    "url": f"/ciphers/{r['slug']}",
                    "kind": "cipher",
                    "desc": f"{enr['lifecycle_badge']} · {r['family'] or '-'} · {r['block_bits'] or '-'}b · {r['rounds'] or '-'}r",
                })
            p_rows = query(
                conn,
                "SELECT slug, title, year, venue FROM papers "
                "WHERE lower(slug) LIKE ? OR lower(title) LIKE ? ORDER BY year DESC LIMIT 6",
                (f"%{ql}%", f"%{ql}%"),
            )
            for r in p_rows:
                items.append({
                    "title": f"📄 {str(r['title'])[:72]}",
                    "url": f"/literature?q={r['slug']}",
                    "kind": "paper",
                    "desc": f"{r['year'] or '-'} · {r['venue'] or '-'} · {r['slug']}",
                })
            items.append({
                "title": f"🏛️ 交给 AI 科研团队统筹研究：{q[:48]}",
                "url": url_for("director_page", topic=q, autorun=1),
                "kind": "director",
                "desc": "AI 首席研究员自主查重、动态组建研究员并行求解、独立核查并生成论文包",
            })
            items.append({
                "title": f"🧭 先查重评估值不值得做：{q[:48]}",
                "url": url_for("research_gate_page", goal=q, autorun=1),
                "kind": "research_gate",
                "desc": "联动本地 KB + 在线 5 源学术库 + GRAVEYARD 评估原创空间与价值",
            })
            items.append({
                "title": f"🚀 发给智能副驾分析：{q[:48]}",
                "url": url_for("copilot_page", prompt=q, autorun=1),
                "kind": "copilot",
                "desc": "立即启动自动规划、求解器核验与证据报告生成",
            })
        return jsonify({"ok": True, "query": q, "items": items})

    @app.route("/designer")
    def designer_page():
        import yaml as _yaml
        from ..analysis import custom_cipher_auditor

        tpls = custom_cipher_auditor.CUSTOM_CIPHER_TEMPLATES
        default_tpl = tpls["present_custom_sbox"]
        default_yaml = _yaml.safe_dump(default_tpl, allow_unicode=True, sort_keys=False)
        return render_template(
            "designer.html",
            templates=tpls,
            templates_json=json.dumps(tpls, ensure_ascii=False),
            default_yaml=default_yaml,
        )

    @app.route("/api/designer/audit", methods=["POST"])
    def api_designer_audit():
        from ..analysis import custom_cipher_auditor

        payload = request.get_json(silent=True) or {}
        spec_raw = payload.get("spec") if "spec" in payload else payload.get("spec_text")
        if not spec_raw:
            return jsonify({"ok": False, "error": "missing spec or spec_text"}), 400
        try:
            dr = max(2, min(8, int(payload.get("dist_rounds") or 3)))
            ri = max(0, min(2, int(payload.get("r_in") if payload.get("r_in") is not None else 1)))
            ro = max(0, min(2, int(payload.get("r_out") if payload.get("r_out") is not None else 1)))
            res = custom_cipher_auditor.audit_custom_cipher(spec_raw, dist_rounds=dr, r_in=ri, r_out=ro)
            return jsonify(res)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/library/<paper_id>/extract-attacks", methods=["POST"])
    def api_library_extract_attacks(paper_id: str):
        payload = request.get_json(silent=True) or {}
        mode = str(payload.get("mode") or "auto").strip().lower()
        if mode not in ("auto", "llm", "heuristic"):
            mode = "auto"
        apply_flag = bool(payload.get("apply", False))
        res = kb_extract_lib.extract_from_library_paper(
            get_db(), paper_id, mode=mode, apply=apply_flag
        )
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/")
    def index():
        from .. import activity as activity_lib, kb_dispatch, lifecycle as _lc, prior_art, watchlist as watchlist_lib

        conn = get_db()
        stats = kb.stats(conn)
        recent = pipeline.list_experiments(conn, 6)
        task_rows = query(conn, "SELECT status, COUNT(*) AS n FROM tasks GROUP BY status")
        task_stats = {r["status"]: r["n"] for r in task_rows}
        analytics = _dashboard_analytics(conn)
        counts = _live_counts(conn)
        lifecycle_buckets = _lc.summarize_lifecycle_counts(kb.list_ciphers(conn))
        solver_counts = kb_dispatch.summarize_solver_counts(conn)
        return render_template(
            "index.html",
            stats=stats,
            recent=recent,
            task_stats=task_stats,
            families=analytics["families"],
            analytics=analytics,
            counts=counts,
            lifecycle_buckets=lifecycle_buckets,
            solver_counts=solver_counts,
            methods=methods(),
            quick_missions=copilot_lib.QUICK_MISSIONS,
            llm_status=copilot_lib.llm_status(),
            repro_total=counts["repro_total"],
            skills_total=counts["skills_total"],
            cards_total=counts["method_cards"],
            watchlist_count=len(watchlist_lib.list_watches(conn, limit=50)),
            inbox_count=len(prior_art.list_inbox_drafts(limit=100)),
            recent_activity=activity_lib.get_recent_activity(conn, limit=8),
            bookmarks=activity_lib.list_bookmarks(conn, limit=12),
        )

    @app.route("/api/dashboard/analytics")
    def api_dashboard_analytics():
        conn = get_db()
        return jsonify({"counts": _live_counts(conn), **_dashboard_analytics(conn)})

    @app.route("/copilot")
    def copilot_page():
        conn = get_db()
        initial_prompt = request.args.get("prompt", "").strip()
        autorun = request.args.get("autorun", "") in ("1", "true", "yes")
        return render_template(
            "copilot.html",
            quick_missions=copilot_lib.QUICK_MISSIONS,
            llm_status=copilot_lib.llm_status(),
            history=copilot_lib.list_copilot_runs(conn, limit=15),
            recent_sessions=agent_session_lib.list_sessions(conn, limit=10),
            counts=_live_counts(conn),
            initial_prompt=initial_prompt,
            autorun=autorun,
            initial_session_id=request.args.get("session_id", "").strip(),
        )

    @app.route("/api/copilot/export/<int:run_id>")
    def api_copilot_export(run_id: int):
        from flask import Response

        conn = get_db()
        copilot_lib.ensure_copilot_table(conn)
        rows = query(conn, "SELECT * FROM copilot_runs WHERE id=?", (run_id,))
        if not rows:
            return jsonify({"error": "copilot run not found"}), 404
        row = dict(rows[0])
        md = (
            f"# SymAgent 自主研究报告 #{row['id']}\n\n"
            f"- **时间**：{row.get('created_at')}\n"
            f"- **执行引擎**：`{row.get('engine_used')}`\n"
            f"- **耗时**：{row.get('elapsed_seconds')}s\n\n"
            + str(row.get("summary_md") or "")
            + "\n"
        )
        return Response(
            md,
            mimetype="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="symagent-report-{run_id}.md"'},
        )

    @app.route("/api/copilot/plan", methods=["POST"])
    def api_copilot_plan():
        conn = get_db()
        payload = request.get_json(silent=True) or {}
        prompt = str(payload.get("prompt") or "").strip()
        mode = str(payload.get("mode") or "auto").strip()
        if not prompt:
            return jsonify({"error": "missing prompt"}), 400
        try:
            return jsonify(copilot_lib.execute_copilot_request(conn, prompt, mode=mode, plan_only=True))
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/copilot/run", methods=["POST"])
    def api_copilot_run():
        conn = get_db()
        payload = request.get_json(silent=True) or {}
        prompt = str(payload.get("prompt") or "").strip()
        mode = str(payload.get("mode") or "auto").strip()
        model_override = str(payload.get("model") or "").strip() or None
        raw_sid = payload.get("session_id")
        sid = int(raw_sid) if raw_sid not in (None, "") else None
        if not prompt:
            return jsonify({"error": "missing prompt"}), 400
        try:
            return jsonify(
                copilot_lib.execute_copilot_request(
                    conn, prompt, mode=mode, plan_only=False, model_override=model_override, session_id=sid
                )
            )
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/copilot/stream", methods=["POST"])
    def api_copilot_stream():
        from flask import Response, stream_with_context

        payload = request.get_json(silent=True) or {}
        prompt = str(payload.get("prompt") or "").strip()
        mode = str(payload.get("mode") or "auto").strip()
        model_override = str(payload.get("model") or "").strip() or None
        raw_sid = payload.get("session_id")
        sid = int(raw_sid) if raw_sid not in (None, "") else None
        if not prompt:
            return jsonify({"error": "missing prompt"}), 400

        def _generate():
            sconn = init_db(db_path) if db_path is not None else init_db()
            try:
                for evt in copilot_lib.stream_copilot_request(
                    sconn, prompt, mode=mode, model_override=model_override, session_id=sid
                ):
                    yield f"data: {json.dumps(evt, ensure_ascii=False)}\n\n"
            except Exception as exc:
                yield f"data: {json.dumps({'type': 'error', 'error': str(exc)}, ensure_ascii=False)}\n\n"
            finally:
                sconn.close()

        return Response(
            stream_with_context(_generate()),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.route("/api/copilot/history")
    def api_copilot_history():
        conn = get_db()
        limit = max(1, min(int(request.args.get("limit", 20)), 100))
        return jsonify(copilot_lib.list_copilot_runs(conn, limit=limit))

    @app.route("/workbench")
    def workbench_page():
        conn = get_db()
        return render_template("workbench.html", catalog=web_console_lib.get_workbench_catalog(conn))

    @app.route("/api/workbench/catalog")
    def api_workbench_catalog():
        conn = get_db()
        return jsonify(web_console_lib.get_workbench_catalog(conn))

    @app.route("/api/workbench/run", methods=["POST"])
    def api_workbench_run():
        conn = get_db()
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action") or "").strip()
        params = payload.get("params") or {}
        if not action:
            return jsonify({"ok": False, "error": "missing action"}), 400
        try:
            res = web_console_lib.run_workbench_action(conn, action, params)
            return jsonify(res), (200 if res.get("ok") or "error" not in res else 400)
        except Exception as exc:
            return jsonify({"ok": False, "action": action, "error": str(exc)}), 400

    @app.route("/console")
    def console_page():
        return render_template("console.html", quick_commands=web_console_lib.QUICK_CONSOLE_COMMANDS)

    @app.route("/api/console/commands")
    def api_console_commands():
        return jsonify(web_console_lib.QUICK_CONSOLE_COMMANDS)

    @app.route("/api/console/run", methods=["POST"])
    def api_console_run():
        payload = request.get_json(silent=True) or {}
        command = str(payload.get("command") or "").strip()
        timeout = max(5.0, min(float(payload.get("timeout") or 60.0), 180.0))
        res = web_console_lib.run_cli_command(command, timeout=timeout)
        return jsonify(res), 200

    @app.route("/ciphers")
    def ciphers():
        from .. import kb_dispatch, lifecycle as _lc

        conn = get_db()
        rows = kb.list_ciphers(conn)
        frontiers = {f["cipher_slug"]: f for f in long_horizon_lib.list_all_attack_frontiers(conn)}
        fam_list = sorted({str(r.get("family") or "").strip() for r in rows if r.get("family")})
        lifecycle_buckets = _lc.summarize_lifecycle_counts(rows)
        action_index_map = kb_dispatch.get_action_index_map(conn)
        solver_catalog = kb_dispatch.summarize_solver_counts(conn)
        initial_status = (request.args.get("status") or "").strip().lower()
        initial_family = (request.args.get("family") or "").strip().lower()
        initial_solver = (request.args.get("solver") or "").strip().lower()
        return render_template(
            "ciphers.html",
            ciphers=rows,
            frontiers=frontiers,
            families=fam_list,
            lifecycle_buckets=lifecycle_buckets,
            action_index_map=action_index_map,
            solver_catalog=solver_catalog,
            initial_status=initial_status,
            initial_family=initial_family,
            initial_solver=initial_solver,
        )

    @app.route("/ciphers/<slug>")
    def cipher_detail(slug: str):
        from .. import activity as activity_lib
        from .. import kb_dispatch

        conn = get_db()
        record = kb.get_cipher(conn, slug)
        if not record:
            resolved = kb_dispatch.resolve_cipher_slug(conn, slug)
            if resolved.get("ok") and float(resolved.get("confidence") or 0) >= 0.90 and resolved.get("slug") != slug:
                return redirect(url_for("cipher_detail", slug=resolved["slug"]))
            abort(404)
        related_standards = kb.standards_for_cipher(conn, slug, record.get("name") or slug)
        frontier = long_horizon_lib.get_cipher_attack_frontier(conn, slug)
        starred_keys = {b["item_key"] for b in activity_lib.list_bookmarks(conn, kind="cipher", limit=200)}
        manifest = kb_dispatch.get_cipher_manifest(conn, slug)
        migration = (
            manifest.get("migration")
            if manifest.get("ok") and record.get("lifecycle_status") in ("deprecated", "legacy")
            else None
        )
        return render_template(
            "cipher_detail.html",
            cipher=record,
            standards=related_standards,
            frontier=frontier,
            is_starred=(slug in starred_keys),
            manifest=manifest if manifest.get("ok") else None,
            migration=migration,
        )

    @app.route("/api/kb/resolve")
    def api_kb_resolve():
        from .. import kb_dispatch

        q = (request.args.get("q") or "").strip()
        res = kb_dispatch.resolve_cipher_slug(get_db(), q)
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/api/kb/solvers")
    def api_kb_solvers():
        from .. import kb_dispatch

        rows = kb_dispatch.summarize_solver_counts(get_db())
        return jsonify({"ok": True, "count": len(rows), "solvers": rows})

    @app.route("/api/kb/pick")
    def api_kb_pick():
        from .. import kb_dispatch

        def _opt_int(name: str):
            v = (request.args.get(name) or "").strip()
            return int(v) if v.isdigit() else None

        def _opt_float(name: str):
            v = (request.args.get(name) or "").strip()
            try:
                return float(v) if v else None
            except ValueError:
                return None

        pq_raw = (request.args.get("pq_ready") or "").strip().lower()
        res = kb_dispatch.smart_select_ciphers(
            get_db(),
            status=(request.args.get("status") or "").strip() or None,
            family=(request.args.get("family") or "").strip() or None,
            solver=(request.args.get("solver") or "").strip() or None,
            min_key_bits=_opt_int("min_key_bits"),
            max_key_bits=_opt_int("max_key_bits"),
            min_margin=_opt_float("min_margin"),
            max_margin=_opt_float("max_margin"),
            pq_ready=pq_raw in ("1", "true", "yes", "on"),
            query_text=(request.args.get("q") or "").strip() or None,
            limit=max(1, min(int(request.args.get("limit") or 30), 380)),
        )
        return jsonify(res)

    @app.route("/api/kb/cipher/<path:slug_or_alias>/manifest")
    def api_kb_cipher_manifest(slug_or_alias: str):
        from .. import kb_dispatch

        res = kb_dispatch.get_cipher_manifest(get_db(), slug_or_alias)
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/api/kb/migration/<path:slug_or_alias>")
    def api_kb_migration(slug_or_alias: str):
        from .. import kb_dispatch

        limit = max(1, min(int(request.args.get("limit") or 4), 8))
        res = kb_dispatch.recommend_cipher_migration(get_db(), slug_or_alias, limit=limit)
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/auto-analyze")
    def auto_analyze_page():
        initial_cipher = (request.args.get("cipher") or request.args.get("q") or "").strip()
        initial_depth = (request.args.get("depth") or "standard").strip().lower()
        return render_template(
            "auto_analyze.html",
            initial_cipher=initial_cipher,
            initial_depth=initial_depth,
        )

    @app.route("/api/auto-analyze", methods=["GET", "POST"])
    def api_auto_analyze():
        from .. import kb_dispatch

        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            cipher_q = str(body.get("cipher") or body.get("q") or "").strip()
            depth = str(body.get("depth") or "standard").strip().lower()
        else:
            cipher_q = (request.args.get("cipher") or request.args.get("q") or "").strip()
            depth = (request.args.get("depth") or "standard").strip().lower()
        if not cipher_q:
            return jsonify({"ok": False, "error": "请提供 cipher 或 q 参数（支持算法名/中文别名/标准号）"}), 400
        res = kb_dispatch.auto_analyze_cipher(get_db(), cipher_q, depth=depth)
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/briefing")
    def briefing_page():
        from .. import automation_hub

        briefing = automation_hub.generate_daily_briefing(get_db())
        return render_template("briefing.html", briefing=briefing)

    @app.route("/api/briefing")
    def api_briefing():
        from .. import automation_hub

        top_gaps = max(1, min(int(request.args.get("top_gaps") or 6), 15))
        dep_n = max(1, min(int(request.args.get("deprecated_sample") or 8), 20))
        return jsonify(automation_hub.generate_daily_briefing(get_db(), top_gaps=top_gaps, deprecated_sample=dep_n))

    @app.route("/api/briefing.md")
    def api_briefing_md():
        from .. import automation_hub

        b = automation_hub.generate_daily_briefing(get_db())
        return Response(
            b["markdown"],
            mimetype="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="symagent_daily_briefing.md"'},
        )

    @app.route("/api/batch-audit", methods=["POST"])
    def api_batch_audit():
        from .. import automation_hub

        body = request.get_json(silent=True) or {}
        raw_ciphers = body.get("ciphers")
        if isinstance(raw_ciphers, str):
            raw_ciphers = [x.strip() for x in raw_ciphers.replace("，", ",").split(",") if x.strip()]
        res = automation_hub.run_batch_cipher_audit(
            get_db(),
            status=(str(body.get("status") or "").strip() or None),
            portfolio_id=(str(body.get("portfolio_id") or "").strip() or None),
            ciphers=raw_ciphers if isinstance(raw_ciphers, list) else None,
            limit=max(1, min(int(body.get("limit") or 20), 50)),
        )
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/batch-audit.csv", methods=["POST"])
    def api_batch_audit_csv():
        from .. import automation_hub

        body = request.get_json(silent=True) or {}
        raw_ciphers = body.get("ciphers")
        if isinstance(raw_ciphers, str):
            raw_ciphers = [x.strip() for x in raw_ciphers.replace("，", ",").split(",") if x.strip()]
        res = automation_hub.run_batch_cipher_audit(
            get_db(),
            status=(str(body.get("status") or "").strip() or None),
            portfolio_id=(str(body.get("portfolio_id") or "").strip() or None),
            ciphers=raw_ciphers if isinstance(raw_ciphers, list) else None,
            limit=max(1, min(int(body.get("limit") or 20), 50)),
        )
        if not res.get("ok"):
            return jsonify(res), 400
        return Response(
            automation_hub.to_batch_csv(res),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="symagent_batch_audit.csv"'},
        )

    @app.route("/ciphers/<slug>/dossier")
    def cipher_dossier_page(slug: str):
        from .. import dossier as _dossier

        conn = get_db()
        run_solvers = request.args.get("solvers", "1").strip().lower() not in ("0", "false", "no")
        res = _dossier.generate_cipher_dossier(conn, slug, run_solvers=run_solvers)
        if not res.get("ok"):
            abort(404)
        return render_template("cipher_dossier.html", dossier=res)

    @app.route("/api/ciphers/<slug>/dossier")
    def api_cipher_dossier(slug: str):
        from .. import dossier as _dossier

        conn = get_db()
        run_solvers = request.args.get("solvers", "1").strip().lower() not in ("0", "false", "no")
        res = _dossier.generate_cipher_dossier(conn, slug, run_solvers=run_solvers)
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/api/ciphers/<slug>/dossier.md")
    def api_cipher_dossier_md(slug: str):
        from .. import dossier as _dossier

        conn = get_db()
        res = _dossier.generate_cipher_dossier(conn, slug, run_solvers=True)
        if not res.get("ok"):
            abort(404)
        return Response(
            res["markdown"],
            mimetype="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{slug}_dossier.md"'},
        )

    @app.route("/api/ciphers/<slug>/dossier.tex")
    def api_cipher_dossier_tex(slug: str):
        from .. import dossier as _dossier

        conn = get_db()
        res = _dossier.generate_cipher_dossier(conn, slug, run_solvers=True)
        if not res.get("ok"):
            abort(404)
        return Response(
            res["latex"],
            mimetype="application/x-tex; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{slug}_dossier.tex"'},
        )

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
        from .. import prior_art

        conn = get_db()
        category = request.args.get("category", "").strip()
        initial_q = request.args.get("q", "").strip()
        if category:
            papers = query(
                conn,
                "SELECT * FROM papers WHERE category=? OR subcategory=? ORDER BY category, subcategory, year",
                (category, category),
            )
        else:
            papers = query(conn, "SELECT * FROM papers ORDER BY category, subcategory, year")
        cats = query(conn, "SELECT DISTINCT category FROM papers WHERE category IS NOT NULL ORDER BY category")
        repro_slugs = set(paper_repro_suite.REPRODUCTIONS.keys())
        return render_template(
            "literature.html",
            papers=[dict(r) for r in papers],
            categories=[r["category"] for r in cats],
            selected=category,
            initial_q=initial_q,
            repro_slugs=repro_slugs,
            inbox_count=len(prior_art.list_inbox_drafts(limit=100)),
        )

    @app.route("/api/papers/<slug>/bibtex")
    def api_paper_bibtex(slug: str):
        from .. import bibtex_export

        conn = get_db()
        row = query(conn, "SELECT * FROM papers WHERE slug=?", (slug,))
        if not row:
            return jsonify({"ok": False, "error": "paper not found"}), 404
        p = dict(row[0])
        bib = bibtex_export.format_paper_bibtex(p, reproduced=(slug in paper_repro_suite.REPRODUCTIONS))
        return Response(bib + "\n", mimetype="application/x-bibtex; charset=utf-8")

    @app.route("/skills")
    def skills_page():
        from .. import skills as skills_lib
        from ..analysis import paper_repro_suite

        q = request.args.get("q", "").strip().lower()
        only = request.args.get("only", "").strip().lower()
        tier_filter = request.args.get("tier", "").strip()
        repro_by_skill = {
            it["skill_name"]: it for it in paper_repro_suite.list_reproductions()
        }
        items = []
        for s in skills_lib.list_skills():
            is_p = skills_lib.is_paper_skill(s)
            rep_meta = repro_by_skill.get(s["name"])
            if only == "paper" and not is_p:
                continue
            if only == "role" and is_p:
                continue
            if only == "runnable" and not rep_meta:
                continue
            if tier_filter and (not rep_meta or rep_meta.get("repro_tier_short") != tier_filter):
                continue
            if q and q not in (s["name"] + " " + s["description"] + " " + " ".join(s["tags"])).lower():
                continue
            items.append({
                "name": s["name"],
                "description": s["description"],
                "tags": s["tags"],
                "roles": s["roles"],
                "is_paper": is_p,
                "runnable": bool(rep_meta),
                "paper_slug": rep_meta["paper_slug"] if rep_meta else None,
                "repro_tier_short": rep_meta.get("repro_tier_short") if rep_meta else None,
                "repro_tier_label": rep_meta.get("repro_tier_label") if rep_meta else None,
            })
        return render_template(
            "skills.html",
            skills=items,
            total_all=len(skills_lib.list_skills()),
            total_runnable=len(repro_by_skill),
            q=request.args.get("q", ""),
            only=only,
            tier=tier_filter,
        )

    @app.route("/skills/<slug>")
    def skill_detail(slug: str):
        from .. import skills as skills_lib
        from ..analysis import paper_repro_suite

        skill = skills_lib.get_skill(slug)
        if not skill:
            abort(404)
        repro = next(
            (it for it in paper_repro_suite.list_reproductions() if it["skill_name"] == skill["name"]),
            None,
        )
        return render_template("skill_detail.html", skill=skill, repro=repro)

    @app.route("/api/skills")
    def api_skills():
        from ..analysis import paper_repro_suite

        q = request.args.get("q", "").strip()
        only = request.args.get("only", "").strip().lower()
        repro_by_skill = {
            it["skill_name"]: it["paper_slug"]
            for it in paper_repro_suite.list_reproductions()
        }
        if q:
            return jsonify(skills_lib.search_skills(q, limit=50))
        out = []
        for s in skills_lib.list_skills():
            is_p = skills_lib.is_paper_skill(s)
            if only == "paper" and not is_p:
                continue
            if only == "role" and is_p:
                continue
            if only == "runnable" and s["name"] not in repro_by_skill:
                continue
            out.append({
                "name": s["name"],
                "description": s["description"],
                "tags": s["tags"],
                "roles": s["roles"],
                "is_paper": is_p,
                "repro_slug": repro_by_skill.get(s["name"]),
            })
        return jsonify(out)

    @app.route("/api/repro-papers")
    def api_repro_papers():
        from ..analysis import paper_repro_suite

        return jsonify(paper_repro_suite.list_reproductions())

    @app.route("/api/blind-bench")
    def api_blind_bench():
        from ..analysis import blind_bench

        seed = request.args.get("seed", 2026, type=int)
        return jsonify(blind_bench.run_blind_discovery_benchmark(seed=seed, timeout=15.0))

    @app.route("/capabilities")
    def capabilities_page():
        from .. import platform_audit, semantic_search
        from ..analysis import paper_repro_suite

        conn = get_db()
        rep = platform_audit.build(conn)
        sc = scorecard_lib.build(conn, include_graph=False)
        stats = kb.stats(conn)
        sem_q = request.args.get("q", "").strip()
        sem_res = semantic_search.hybrid_search(conn, sem_q, limit=12) if sem_q else None
        return render_template(
            "capabilities.html",
            report=rep,
            scorecard=sc,
            method_cards_total=stats.get("method_cards", 0),
            skills_total=stats.get("skills", 0),
            repro_total=len(paper_repro_suite.list_reproductions()),
            sem_q=sem_q,
            sem_result=sem_res,
        )

    @app.route("/api/semantic-search")
    def api_semantic_search():
        from .. import semantic_search

        q = request.args.get("q", "").strip()
        kind = request.args.get("kind") or None
        limit = request.args.get("limit", 12, type=int)
        return jsonify(semantic_search.hybrid_search(get_db(), q, kind=kind, limit=limit))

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
            "SELECT a.*, c.name AS cipher_name, p.title AS source_title, "
            "p.authors AS source_authors, p.venue AS source_venue, p.url AS source_url "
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

    def _get_paper_graph_data(refresh: bool = False) -> Dict[str, Any]:
        conn = get_db()
        cache_key = _sqlite_cache_key(conn)
        if not refresh and cache_key is not None and _PAPER_GRAPH_CACHE.get("key") == cache_key:
            return _PAPER_GRAPH_CACHE["data"]
        pkg = graph_lib.build_paper_knowledge_graph(conn)
        if cache_key is not None:
            _PAPER_GRAPH_CACHE["key"] = cache_key
            _PAPER_GRAPH_CACHE["data"] = pkg
        return pkg

    @app.route("/graph")
    def graph_page():
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        pkg = _get_paper_graph_data(refresh=refresh)
        return render_template("graph.html", stats=pkg["stats"], analytics=pkg["analytics"])

    @app.route("/api/graph/papers")
    def api_graph_papers():
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        return jsonify(_get_paper_graph_data(refresh=refresh))

    def _filter_paper_subgraph() -> Dict[str, Any]:
        pkg = _get_paper_graph_data(refresh=False)
        method_f = request.args.get("method", "").strip().lower()
        cipher_f = request.args.get("cipher", "").strip().lower()
        tier_f = request.args.get("tier", "").strip()
        try:
            y_min = int(request.args.get("year_min")) if request.args.get("year_min") else None
            y_max = int(request.args.get("year_max")) if request.args.get("year_max") else None
        except ValueError:
            y_min = y_max = None

        matched_paper_ids = set()
        for n in pkg["nodes"]:
            if n["type"] != "paper":
                continue
            m = n.get("meta") or {}
            if method_f and method_f not in [str(x).lower() for x in (m.get("methods") or [])]:
                continue
            if cipher_f and cipher_f not in [str(x).lower() for x in (m.get("repro_ciphers") or [])]:
                continue
            if tier_f and (n.get("repro_tier_short") or m.get("repro_tier_short")) != tier_f:
                continue
            yr = m.get("year")
            if y_min is not None and (not isinstance(yr, int) or yr < y_min):
                continue
            if y_max is not None and (not isinstance(yr, int) or yr > y_max):
                continue
            matched_paper_ids.add(n["id"])

        keep_ids = set(matched_paper_ids)
        sub_edges = []
        for e in pkg["edges"]:
            if e["source"] in matched_paper_ids or e["target"] in matched_paper_ids:
                sub_edges.append(e)
                keep_ids.add(e["source"])
                keep_ids.add(e["target"])
        sub_nodes = [n for n in pkg["nodes"] if n["id"] in keep_ids]
        return {
            "filters": {"method": method_f or None, "cipher": cipher_f or None, "tier": tier_f or None, "year_min": y_min, "year_max": y_max},
            "papers_matched": len(matched_paper_ids),
            "nodes_count": len(sub_nodes),
            "edges_count": len(sub_edges),
            "nodes": sub_nodes,
            "edges": sub_edges,
        }

    @app.route("/api/graph/subgraph.json")
    def api_graph_subgraph_json():
        return jsonify(_filter_paper_subgraph())

    @app.route("/api/graph/subgraph.dot")
    def api_graph_subgraph_dot():
        from flask import Response

        sub = _filter_paper_subgraph()
        lines = ["digraph SymAgentSubgraph {", '  rankdir=LR;', '  node [shape=box, fontsize=10];']
        for n in sub["nodes"][:400]:
            nid = str(n["id"]).replace('"', "'")
            lbl = str(n.get("label") or nid).replace('"', "'").replace("\n", " ")[:60]
            lines.append(f'  "{nid}" [label="{lbl} ({n["type"]})"];')
        kept = {n["id"] for n in sub["nodes"][:400]}
        for e in sub["edges"]:
            if e["source"] in kept and e["target"] in kept:
                s = str(e["source"]).replace('"', "'")
                t = str(e["target"]).replace('"', "'")
                et = str(e.get("type") or "").replace('"', "'")
                lines.append(f'  "{s}" -> "{t}" [label="{et}"];')
        lines.append("}")
        return Response(
            "\n".join(lines),
            mimetype="text/vnd.graphviz; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="symagent_subgraph.dot"'},
        )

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
        conn = get_db()
        sc = scorecard_lib.build(conn, include_graph=False)
        md = scorecard_lib.to_markdown(sc)
        return render_template("scorecard.html", scorecard=sc, markdown=md)

    @app.route("/api/scorecard/quick-baseline", methods=["POST"])
    def api_scorecard_quick_baseline():
        from .. import evidence as _ev
        from .. import memory as _mem
        from ..research import pipeline as _pipe

        conn = get_db()
        exp = _pipe.run_experiment(conn, "present", method="differential", max_rounds=2, timeout=8.0, engine="cpsat")
        exp_id = int(exp.get("id") or 0)
        if exp_id:
            best = exp.get("best_result") or {}
            repro_ok = bool(best.get("verified") or (best.get("verification") or {}).get("ok"))
            _ev.record_evidence(
                conn,
                "reproduction_check",
                {
                    "ok": repro_ok,
                    "cipher": "present",
                    "rounds": 2,
                    "method": "differential",
                    "source": "scorecard_quick_baseline",
                },
                experiment_id=exp_id,
            )
        try:
            _mem.sync_from_db(conn)
        except Exception:
            pass
        sc = scorecard_lib.build(conn, include_graph=False)
        return jsonify({
            "ok": True,
            "experiment_id": exp_id,
            "status": exp.get("status"),
            "scores": sc["scores"],
            "experiments": sc["experiments"],
        })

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

    def _get_kb_freshness_cached(conn, refresh: bool = False) -> Dict[str, Any]:
        from ..analysis import kb_freshness_auditor

        ck = _sqlite_cache_key(conn)
        if not refresh and ck is not None and _DB_AUDIT_CACHE.get("fresh_key") == ck:
            return _DB_AUDIT_CACHE["fresh_data"]
        res = kb_freshness_auditor.run_kb_freshness_audit(conn)
        if ck is not None:
            _DB_AUDIT_CACHE["fresh_key"] = ck
            _DB_AUDIT_CACHE["fresh_data"] = res
        return res

    @app.route("/db-audit")
    def db_audit_page():
        conn = get_db()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        report = db_audit_lib.audit(conn)
        freshness = _get_kb_freshness_cached(conn, refresh=refresh)
        return render_template("db_audit.html", report=report, freshness=freshness)

    @app.route("/api/db-audit")
    def api_db_audit():
        return jsonify(db_audit_lib.audit(get_db()))

    @app.route("/api/kb-freshness.json")
    def api_kb_freshness_json():
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        return jsonify(_get_kb_freshness_cached(get_db(), refresh=refresh))

    @app.route("/db-audit/fix", methods=["POST"])
    def db_audit_fix():
        result = db_audit_lib.apply_safe_fixes(
            get_db(),
            fix_stale=request.form.get("fix_stale") == "1",
            fix_fts=request.form.get("fix_fts") == "1",
            optimize=True,
        )
        _DB_AUDIT_CACHE.clear()
        _PAPER_GRAPH_CACHE.clear()
        flash(f"数据库维护完成：{result}", "good")
        return redirect(url_for("db_audit_page"))

    @app.route("/api/kb/sync", methods=["POST"])
    def api_kb_sync():
        from .. import kb_sync

        body = request.get_json(silent=True) or {}
        res = kb_sync.run_kb_sync(
            get_db(),
            export_artifacts=bool(body.get("export_artifacts", True)),
            fix_fts=bool(body.get("fix_fts", True)),
            normalize_taxonomy=bool(body.get("normalize_taxonomy", False)),
        )
        _DB_AUDIT_CACHE.clear()
        _PAPER_GRAPH_CACHE.clear()
        return jsonify(res), (200 if res.get("ok") else 500)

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

    @app.route("/library")
    def library_page():
        conn = get_db()
        status = (request.args.get("status") or "").strip() or None
        q = (request.args.get("q") or "").strip()
        hits = library_lib.search(conn, q, limit=20) if q else []
        return render_template(
            "library.html",
            papers=library_lib.list_papers(conn, limit=200),
            cards=library_lib.list_cards(conn, status=status, limit=100),
            stats=library_lib.stats(conn),
            selected_status=status or "",
            q=q,
            hits=hits,
        )

    @app.route("/library/paper/<paper_id>")
    def library_paper(paper_id: str):
        conn = get_db()
        paper = library_lib.get_paper(conn, paper_id)
        if not paper:
            abort(404)
        page = request.args.get("page", type=int)
        pages = str(page) if page else None
        try:
            read = library_lib.read_pages(conn, paper["paper_id"], pages=pages, max_chars=20000)
        except ValueError:
            read = {"text": "", "pages_included": [], "total_pages": paper.get("total_pages") or 0}
        cards = library_lib.list_cards(conn, paper=paper["paper_id"], limit=50)
        return render_template("library_paper.html", paper=paper, read=read, cards=cards,
                               selected_page=page)

    @app.route("/library/card/<int:card_id>/review", methods=["POST"])
    def library_card_review(card_id: int):
        conn = get_db()
        card = library_lib.get_card(conn, card_id)
        if not card:
            abort(404)
        action = (request.form.get("action") or "").strip().lower()
        reviewer = (request.form.get("reviewer") or "web-reviewer").strip()[:80]
        note = (request.form.get("note") or "").strip()[:400]
        try:
            if action == "approve":
                library_lib.review_card(conn, card_id, approve=True, reviewer=reviewer, note=note)
            elif action == "reject":
                library_lib.review_card(conn, card_id, approve=False, reviewer=reviewer, note=note)
            elif action == "withdraw":
                library_lib.withdraw_card(conn, card_id, reviewer=reviewer, note=note)
            else:
                flash("未知审核动作。", "warn")
                return redirect(url_for("library_page"))
        except ValueError as exc:
            flash(f"审核失败：{exc}", "warn")
            return redirect(url_for("library_page"))
        flash(f"知识卡 #{card_id} 已处理：{action}", "good")
        next_url = request.form.get("next") or url_for("library_page")
        if not str(next_url).startswith("/"):
            next_url = url_for("library_page")
        return redirect(next_url)

    @app.route("/api/library")
    def api_library():
        conn = get_db()
        return jsonify({
            "stats": library_lib.stats(conn),
            "papers": library_lib.list_papers(conn, limit=int(request.args.get("limit", 100))),
            "cards": library_lib.list_cards(
                conn, status=request.args.get("status"), paper=request.args.get("paper"),
                limit=int(request.args.get("card_limit", 50)),
            ),
        })

    @app.route("/api/library/search")
    def api_library_search():
        q = request.args.get("q", "").strip()
        if not q:
            return jsonify({"error": "missing q"}), 400
        return jsonify(library_lib.search(
            get_db(), q, limit=int(request.args.get("limit", 8)), paper=request.args.get("paper")
        ))

    def _handle_library_upload():
        import tempfile

        conn = get_db()
        up = request.files.get("file")
        if not up or not up.filename:
            raise ValueError("请选择要上传的 .pdf / .txt / .md 文件")
        raw_name = Path(up.filename).name
        suffix = Path(raw_name).suffix.lower()
        if suffix not in (".pdf", ".txt", ".md", ".markdown", ".tex"):
            raise ValueError(f"不支持的文件类型 {suffix}（仅支持 .pdf / .txt / .md / .tex）")
        data_bytes = up.read()
        if not data_bytes:
            raise ValueError("上传文件内容为空")
        if len(data_bytes) > 40 * 1024 * 1024:
            raise ValueError("单个文件超过 40 MB 上限")

        paper_slug = (request.form.get("paper_slug") or "").strip() or None
        title = (request.form.get("title") or "").strip() or None
        authors = (request.form.get("authors") or "").strip() or None
        year_raw = (request.form.get("year") or "").strip()
        year = int(year_raw) if year_raw.isdigit() else None
        venue = (request.form.get("venue") or "").strip() or None
        auto_distill = (request.form.get("auto_distill") or "1").strip().lower() not in ("0", "false", "no", "off")
        use_llm = (request.form.get("use_llm") or "1").strip().lower() not in ("0", "false", "no", "off")

        with tempfile.TemporaryDirectory(prefix="symagent_lib_up_") as tmpdir:
            safe_name = re.sub(r"[^A-Za-z0-9._\-\u4e00-\u9fff]+", "_", raw_name).strip("._") or f"paper{suffix}"
            tmp_path = Path(tmpdir) / safe_name
            tmp_path.write_bytes(data_bytes)
            paper = library_lib.add_file(
                conn,
                tmp_path,
                paper_slug=paper_slug,
                title=title,
                authors=authors,
                year=year,
                venue=venue,
            )

        distill_res = None
        if auto_distill:
            try:
                distill_res = library_lib.distill_cards_for_paper(
                    conn, paper["paper_id"], use_llm=use_llm
                )
            except Exception as exc:
                distill_res = {"ok": False, "error": str(exc), "cards_created": 0}
        return {"ok": True, "paper": paper, "distill": distill_res}

    @app.route("/library/upload", methods=["POST"])
    def library_upload_form():
        try:
            res = _handle_library_upload()
            p = res["paper"]
            d = res.get("distill") or {}
            flash(
                f"已归档《{p['title']}》（{p.get('total_pages')} 页），"
                f"自动提炼待审知识卡 {d.get('cards_created', 0)} 张（引擎：{d.get('engine_used', '-')}）。",
                "good",
            )
        except Exception as exc:
            flash(f"上传失败：{exc}", "warn")
        return redirect(url_for("library_page"))

    @app.route("/api/library/upload", methods=["POST"])
    def api_library_upload():
        try:
            return jsonify(_handle_library_upload())
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/library/paper/<paper_id>/distill", methods=["POST"])
    def api_library_distill(paper_id: str):
        conn = get_db()
        payload = request.get_json(silent=True) or {}
        use_llm = bool(payload.get("use_llm", True))
        model_override = str(payload.get("model") or "").strip() or None
        try:
            res = library_lib.distill_cards_for_paper(
                conn, paper_id, use_llm=use_llm, model_override=model_override
            )
            return jsonify(res)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/living-memory")
    def living_memory_page():
        return render_template(
            "living_memory.html",
            status=living_memory_lib.status(),
            files=living_memory_lib.read_all(include_private=True),
        )

    @app.route("/api/living-memory")
    def api_living_memory():
        return jsonify({"status": living_memory_lib.status(), "files": living_memory_lib.read_all()})

    @app.route("/settings")
    def settings_page():
        from .. import config as config_lib

        conn = get_db()
        return render_template(
            "settings.html",
            settings=config_lib.masked_llm_settings(),
            providers=config_lib.list_providers(),
            usage_summary=usage_lib.summary(conn),
        )

    @app.route("/api/settings", methods=["GET", "POST"])
    def api_settings():
        from .. import config as config_lib

        if request.method == "GET":
            return jsonify({
                "ok": True,
                "settings": config_lib.masked_llm_settings(),
                "providers": config_lib.list_providers(),
            })
        payload = request.get_json(silent=True) or {}
        try:
            updated = config_lib.save_llm_settings(payload)
            return jsonify({"ok": True, "settings": updated})
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/settings/test-llm", methods=["POST"])
    def api_settings_test_llm():
        import time as _time
        from ..agent.llm import LLMClient, LLMError, detect_model_profile

        payload = request.get_json(silent=True) or {}
        tier = str(payload.get("tier") or "default").strip().lower()
        model_override = str(payload.get("model") or "").strip() or None
        cfg = load_config().get("llm") or {}
        if not (cfg.get("api_key") and (model_override or cfg.get("model"))):
            return jsonify({"ok": False, "error": "未配置 API Key 或模型名称"}), 400
        client = LLMClient.from_config(cfg, tier=tier, timeout=45, model_override=model_override)
        profile = detect_model_profile(client.model, client.base_url, client.provider)
        t0 = _time.perf_counter()
        try:
            data = client.chat(
                [{"role": "user", "content": "Reply with exactly: SYMAGENT_LLM_OK"}],
                temperature=0.0,
            )
            elapsed_ms = round((_time.perf_counter() - t0) * 1000.0, 1)
            rec = usage_lib.record_usage(get_db(), cfg.get("provider"), client.model, "settings_test", data)
            msg = ((data.get("choices") or [{}])[0].get("message") or {})
            return jsonify({
                "ok": True,
                "model": client.model,
                "tier": tier,
                "profile": profile["family"],
                "latency_ms": elapsed_ms,
                "reply": str(msg.get("content") or "")[:300],
                "has_reasoning_content": bool(msg.get("reasoning_content")),
                "reasoning_preview": str(msg.get("reasoning_content") or "")[:200],
                "usage": rec,
            })
        except LLMError as exc:
            return jsonify({"ok": False, "model": client.model, "error": str(exc)}), 502

    @app.route("/api/export/thesis-pack.zip")
    def api_export_thesis_pack():
        from flask import Response
        from .. import thesis_export

        zip_bytes, _meta = thesis_export.build_thesis_pack_zip(get_db())
        return Response(
            zip_bytes,
            mimetype="application/zip",
            headers={"Content-Disposition": 'attachment; filename="symagent-thesis-reproducibility-pack.zip"'},
        )

    @app.route("/team")
    def team_page():
        conn = get_db()
        return render_template("team_runs.html", runs=team_lib.list_runs(conn, limit=50),
                               roles=roles_lib.list_roles(),
                               role_tiers=roles_lib.ROLE_MODEL_TIERS,
                               web_jobs=web_jobs_lib.list_jobs(conn, limit=30),
                               skills=skills_lib.list_skills(),
                               repro_total=len(paper_repro_suite.list_reproductions()))

    @app.route("/api/team/<int:run_id>/retry-step", methods=["POST"])
    def api_team_retry_step(run_id: int):
        payload = request.get_json(silent=True) or {}
        role_name = str(payload.get("role") or "").strip() or None
        resume_now = bool(payload.get("resume", False))
        try:
            res = team_lib.retry_step(get_db(), run_id, role_name=role_name, resume_now=resume_now)
            return jsonify(res)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/team/stream", methods=["POST"])
    def api_team_stream():
        import queue
        import threading
        from flask import Response, stream_with_context

        payload = request.get_json(silent=True) or {}
        run_id = payload.get("run_id")
        goal = str(payload.get("goal") or "").strip()
        roles_str = str(payload.get("roles") or "").strip() or None
        cipher = str(payload.get("cipher") or "").strip() or None
        if not run_id and not goal:
            return jsonify({"error": "missing goal or run_id"}), 400

        def _generate():
            sconn = init_db(db_path) if db_path is not None else init_db()
            try:
                if run_id:
                    rid = int(run_id)
                else:
                    seq = team_lib.parse_roles(roles_str)
                    created = team_lib.create_run(sconn, goal, seq, cipher=cipher)
                    rid = int(created["id"])

                db_row = sconn.execute("PRAGMA database_list").fetchone()
                db_file = str(db_row[2] if db_row and len(db_row) >= 3 else "")
                if db_file and db_file != ":memory:":
                    ev_q: "queue.Queue[Any]" = queue.Queue()

                    def _worker() -> None:
                        wconn = init_db(Path(db_file))
                        try:
                            team_lib.run_existing(wconn, rid, resume=True, stream=True, on_event=ev_q.put)
                        except Exception as exc:
                            ev_q.put({"type": "error", "error": str(exc)})
                        finally:
                            wconn.close()
                            ev_q.put(None)

                    th = threading.Thread(target=_worker, daemon=True)
                    th.start()
                    while True:
                        item = ev_q.get()
                        if item is None:
                            break
                        yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
                    th.join(timeout=5.0)
                else:
                    events: list = []
                    team_lib.run_existing(sconn, rid, resume=True, stream=True, on_event=events.append)
                    for ev in events:
                        yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
            except Exception as exc:
                yield f"data: {json.dumps({'type': 'error', 'error': str(exc)}, ensure_ascii=False)}\n\n"
            finally:
                sconn.close()

        return Response(
            stream_with_context(_generate()),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.route("/api/web-jobs")
    def api_web_jobs():
        return jsonify(web_jobs_lib.list_jobs(get_db(), limit=int(request.args.get("limit", 30))))

    @app.route("/api/web-jobs/submit", methods=["POST"])
    def api_web_jobs_submit():
        payload = request.get_json(silent=True) or {}
        try:
            job = web_jobs_lib.submit_job(
                get_db(),
                job_type=str(payload.get("job_type") or ""),
                title=str(payload.get("title") or ""),
                params=payload.get("params") or {},
                start_background=bool(payload.get("background", True)),
                db_path=db_path,
            )
            return jsonify(job), 200
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/web-jobs/<int:job_id>/cancel", methods=["POST"])
    def api_web_jobs_cancel(job_id: int):
        try:
            return jsonify(web_jobs_lib.cancel_job(get_db(), job_id))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404

    @app.route("/api/web-jobs/<int:job_id>/retry", methods=["POST"])
    def api_web_jobs_retry(job_id: int):
        try:
            return jsonify(web_jobs_lib.retry_job(get_db(), job_id, start_background=True, db_path=db_path))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404

    @app.route("/reviews")
    def reviews_page():
        return render_template("reviews.html", reviews=blind_review_lib.list_reviews(get_db(), limit=30))

    @app.route("/api/reviews")
    def api_reviews():
        return jsonify(blind_review_lib.list_reviews(get_db(), limit=int(request.args.get("limit", 30))))

    @app.route("/api/reviews/start", methods=["POST"])
    def api_reviews_start():
        payload = request.get_json(silent=True) or {}
        try:
            brief = blind_review_lib.start_review(
                get_db(),
                title=str(payload.get("title") or ""),
                challenge_spec=str(payload.get("challenge_spec") or ""),
                author_claim=payload.get("author_claim") or {},
                target_kind=str(payload.get("target_kind") or "experiment"),
                target_id=str(payload.get("target_id") or ""),
                reviewer=str(payload.get("reviewer") or "verifier"),
            )
            return jsonify(brief), 200
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/reviews/<int:review_id>/draft", methods=["POST"])
    def api_reviews_draft(review_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            res = blind_review_lib.submit_first_draft(
                get_db(),
                review_id,
                reviewer=str(payload.get("reviewer") or "verifier"),
                independent_result=payload.get("independent_result") or {},
                reasoning=str(payload.get("reasoning") or ""),
            )
            return jsonify(res), 200
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/reviews/<int:review_id>/reconcile", methods=["POST"])
    def api_reviews_reconcile(review_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            res = blind_review_lib.reconcile_review(
                get_db(),
                review_id,
                lead=str(payload.get("lead") or "lead"),
                resolution_note=str(payload.get("resolution_note") or ""),
            )
            return jsonify(res), 200
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/team/<int:run_id>")
    def team_detail(run_id: int):
        conn = get_db()
        run = team_lib.get_run(conn, run_id)
        if not run:
            abort(404)
        return render_template("team_run_detail.html", run=run,
                               markdown=team_lib.markdown_run(run))

    @app.route("/api/team-runs")
    def api_team_runs():
        return jsonify(team_lib.list_runs(get_db(), limit=int(request.args.get("limit", 30))))

    @app.route("/api/team-runs/<int:run_id>")
    def api_team_run(run_id: int):
        run = team_lib.get_run(get_db(), run_id)
        if not run:
            return jsonify({"error": "team run not found"}), 404
        return jsonify(run)

    @app.route("/api/roles")
    def api_roles():
        return jsonify(roles_lib.list_roles())

    @app.route("/missions")
    def missions_page():
        conn = get_db()
        missions = long_horizon_lib.list_missions(conn, limit=50)
        ciphers_list = kb.list_ciphers(conn)
        pre_cipher = request.args.get("cipher", "").strip().lower()
        counts = _live_counts(conn)
        return render_template(
            "missions.html",
            missions=missions,
            ciphers=ciphers_list,
            pre_cipher=pre_cipher,
            counts=counts,
        )

    @app.route("/api/missions")
    def api_missions():
        return jsonify(long_horizon_lib.list_missions(get_db(), limit=int(request.args.get("limit", 50))))

    @app.route("/api/missions/start", methods=["POST"])
    def api_missions_start():
        data = request.get_json(silent=True) or {}
        conn = get_db()
        try:
            m = long_horizon_lib.create_mission(
                conn,
                goal=str(data.get("goal") or f"自主探索 {data.get('cipher', '')} 降轮攻击与区分器边界"),
                cipher_slug=str(data.get("cipher") or ""),
                direction=str(data.get("direction") or "auto"),
                title=data.get("title"),
                max_iterations=int(data.get("max_iterations") or 20),
                stop_on_discovery=bool(data.get("stop_on_discovery", False)),
            )
            if data.get("background", True):
                res = long_horizon_lib.start_mission_background(db_path or Path(load_config()["database"]["path"]), int(m["id"]))
            else:
                res = long_horizon_lib.run_mission(conn, int(m["id"]), max_steps=int(data.get("steps") or 3))
            return jsonify({"ok": True, "mission": res})
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/missions/<int:mission_id>")
    def api_mission_detail(mission_id: int):
        try:
            return jsonify(long_horizon_lib.get_mission(get_db(), mission_id))
        except KeyError:
            abort(404)

    @app.route("/api/missions/<int:mission_id>/step", methods=["POST"])
    def api_mission_step(mission_id: int):
        data = request.get_json(silent=True) or {}
        steps = max(1, min(20, int(data.get("steps") or 1)))
        try:
            return jsonify({"ok": True, "mission": long_horizon_lib.run_mission(get_db(), mission_id, max_steps=steps)})
        except KeyError:
            abort(404)

    @app.route("/api/missions/<int:mission_id>/stop", methods=["POST"])
    def api_mission_stop(mission_id: int):
        try:
            return jsonify({"ok": True, "mission": long_horizon_lib.stop_mission(get_db(), mission_id)})
        except KeyError:
            abort(404)

    @app.route("/attack-rounds")
    def attack_rounds_page():
        conn = get_db()
        rows = long_horizon_lib.list_all_attack_frontiers(conn)
        families = sorted({str(r.get("family") or "other") for r in rows})
        margins = [float(r["security_margin_pct"]) for r in rows if r.get("security_margin_pct") is not None]
        avg_margin = round(sum(margins) / len(margins), 1) if margins else 0.0
        with_source = sum(1 for r in rows if r.get("best_source_slug") or r.get("best_source_title"))
        std_count = sum(1 for r in rows if r.get("best_is_standard"))
        return render_template(
            "attack_rounds.html",
            rows=rows,
            families=families,
            counts=_live_counts(conn),
            avg_margin=avg_margin,
            with_source=with_source,
            std_count=std_count,
            ext_count=len(rows) - std_count,
        )

    @app.route("/api/attack-rounds.json")
    def api_attack_rounds_json():
        conn = get_db()
        rows = long_horizon_lib.list_all_attack_frontiers(conn)
        return jsonify({
            "count": len(rows),
            "with_paper_provenance": sum(1 for r in rows if r.get("best_source_slug") or r.get("best_source_title")),
            "items": rows,
        })

    @app.route("/api/attack-rounds.csv")
    def api_attack_rounds_csv():
        import csv
        import io
        from flask import Response

        conn = get_db()
        rows = long_horizon_lib.list_all_attack_frontiers(conn)
        fields = [
            "cipher_slug", "cipher_name", "family",
            "best_rounds_reached", "best_total_rounds", "security_margin_pct",
            "best_attack_type", "best_model", "best_is_standard",
            "best_time_log2", "best_data_log2", "best_memory_log2", "best_year",
            "best_source_slug", "best_source_title", "best_source_authors",
            "best_source_venue", "best_source_url",
            "standard_rounds_reached", "standard_total_rounds",
            "standard_attack_type", "standard_source_slug", "standard_source_title",
        ]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
        return Response(
            "\ufeff" + buf.getvalue(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="symagent_attack_rounds.csv"'},
        )

    @app.route("/api/frontiers")
    def api_frontiers():
        return jsonify(long_horizon_lib.list_all_attack_frontiers(get_db()))

    @app.route("/api/ciphers/<slug>/frontier")
    def api_cipher_frontier(slug: str):
        try:
            return jsonify(long_horizon_lib.get_cipher_attack_frontier(get_db(), slug))
        except KeyError:
            abort(404)

    @app.route("/api/ciphers/<slug>/evolution.json")
    def api_cipher_evolution(slug: str):
        conn = get_db()
        c = query(conn, "SELECT slug, name, rounds, family FROM ciphers WHERE slug=?", (slug.strip().lower(),))
        if not c:
            return jsonify({"error": f"unknown cipher: {slug}"}), 404
        cinfo = dict(c[0])
        rows = query(
            conn,
            "SELECT a.id, a.variant, a.attack_type, a.model, a.access_model, "
            "a.rounds_broken, a.distinguisher_rounds, a.total_rounds, a.time_log2, "
            "a.data_log2, a.memory_log2, a.year, a.source_slug, a.notes, "
            "p.title AS source_title, p.venue AS source_venue "
            "FROM attacks a LEFT JOIN papers p ON p.slug = a.source_slug "
            "WHERE a.cipher_slug=? ORDER BY COALESCE(a.year, 9999) ASC, COALESCE(a.rounds_broken, a.distinguisher_rounds, 0) ASC",
            (cinfo["slug"],),
        )
        timeline = []
        running_max = 0
        for r in rows:
            item = dict(r)
            reached = item["rounds_broken"] if item["rounds_broken"] is not None else (item["distinguisher_rounds"] or 0)
            if reached > running_max:
                running_max = reached
            item["rounds_reached"] = reached
            item["cumulative_best_rounds"] = running_max
            timeline.append(item)
        return jsonify({
            "cipher": cinfo,
            "count": len(timeline),
            "methods": sorted({x["attack_type"] for x in timeline if x.get("attack_type")}),
            "timeline": timeline,
        })

    _sbox_explorer_cache = _SBOX_EXPLORER_CACHE

    def _get_sbox_explorer_data(refresh: bool = False) -> Dict[str, Any]:
        def _compute() -> Dict[str, Any]:
            from ..analysis import sbox_analyzer, wide_trail

            sb8 = sbox_analyzer.audit_all_8bit_sboxes()
            sb4_rows = []
            for slug, info in sorted(web_console_lib._sbox_registry().items()):
                label = str(info["label"])
                tbl = list(info["table"])
                inv = sbox_analyzer.sbox_cryptographic_invariants(tbl)
                sb4_rows.append({
                    "slug": slug,
                    "label": label,
                    "hex_table": "".join(f"{x:x}" for x in tbl),
                    "differential_uniformity": inv["differential_uniformity"],
                    "nonlinearity": inv["nonlinearity"],
                    "linearity": inv["linearity"],
                    "boomerang_uniformity": inv.get("boomerang_uniformity", 0),
                    "differential_branch_number": inv["differential_branch_number"],
                    "linear_branch_number": inv["linear_branch_number"],
                    "algebraic_degree": inv.get("max_component_degree", 0),
                    "min_component_degree": inv.get("min_component_degree", 0),
                    "graph_algebraic_immunity": inv.get("graph_algebraic_immunity", 0),
                    "fixed_points": len(inv.get("fixed_points") or []),
                    "is_involution": inv["is_involution"],
                    "is_optimal_4bit": bool(inv.get("is_optimal_4bit")),
                })
            wt = wide_trail.audit_all_diffusion_layers()
            return {
                "sbox8": sb8,
                "sbox4": sb4_rows,
                "wide_trail": wt,
                "opt8_count": sum(1 for x in sb8["items"] if x["differential_uniformity"] == 4 and x["nonlinearity"] == 112),
                "inv8_count": sum(1 for x in sb8["items"] if x["is_involution"]),
                "zero_fp8": sum(1 for x in sb8["items"] if x["fixed_points_count"] == 0),
                "opt4_count": sum(1 for x in sb4_rows if x["is_optimal_4bit"]),
                "mds_count": sum(1 for x in wt["items"] if x["is_mds"]),
            }

        return _ecache.load_or_compute(
            "sbox_explorer",
            ("src/symagent/analysis/sbox_analyzer.py", "src/symagent/analysis/wide_trail.py"),
            _compute,
            refresh=refresh,
            mem_cache=_sbox_explorer_cache,
            mem_key="sbox_explorer",
        )

    @app.route("/sbox-explorer")
    def sbox_explorer_page():
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        data = _get_sbox_explorer_data(refresh=refresh)
        return render_template("sbox_explorer.html", **data)

    @app.route("/api/sbox-explorer.json")
    def api_sbox_explorer_json():
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        return jsonify(_get_sbox_explorer_data(refresh=refresh))

    def _load_benchmarks_report() -> Dict[str, Any]:
        import json

        p = ROOT / "data" / "platform_research_benchmarks.json"
        if not p.exists():
            return {}
        return json.loads(p.read_text(encoding="utf-8"))

    @app.route("/benchmarks-report")
    def benchmarks_report_page():
        rep = _load_benchmarks_report()
        return render_template(
            "benchmarks_report.html",
            report=rep,
            report_available=bool(rep),
        )

    @app.route("/api/benchmarks-report.json")
    def api_benchmarks_report_json():
        rep = _load_benchmarks_report()
        if not rep:
            return jsonify({"error": "platform_research_benchmarks.json not generated yet"}), 404
        return jsonify(rep)

    @app.route("/api/bibliography.bib")
    def api_bibliography_bib():
        from flask import Response
        from .. import bibtex_export

        conn = get_db()
        cipher_f = request.args.get("cipher", "").strip() or None
        q_f = request.args.get("q", "").strip() or None
        bib_text, _cnt = bibtex_export.build_bibtex(conn, cipher=cipher_f, q=q_f)
        fname = f"symagent_{cipher_f}.bib" if cipher_f else "symagent_bibliography.bib"
        return Response(
            bib_text,
            mimetype="application/x-bibtex; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    def _build_compare_items(conn, slugs):
        repro_by_cipher: Dict[str, int] = {}
        for meta in paper_repro_suite.REPRODUCTIONS.values():
            for cs in meta.get("ciphers") or []:
                repro_by_cipher[str(cs).lower()] = repro_by_cipher.get(str(cs).lower(), 0) + 1
        from .. import kb_dispatch as _kbd, lifecycle as _lc

        out = []
        seen = set()
        for sl in slugs:
            raw_tok = str(sl or "").strip()
            s = raw_tok.lower()
            if not s:
                continue
            c_rows = query(conn, "SELECT * FROM ciphers WHERE slug=?", (s,))
            if not c_rows:
                res = _kbd.resolve_cipher_slug(conn, raw_tok)
                if res.get("ok") and float(res.get("confidence") or 0) >= 0.85:
                    s = str(res["slug"])
                    c_rows = query(conn, "SELECT * FROM ciphers WHERE slug=?", (s,))
            if not c_rows or s in seen:
                continue
            seen.add(s)
            c = dict(c_rows[0])
            c = _lc.enrich_cipher_row(c)
            spec = jload(c.get("spec_json"), {})
            kat_rows = query(conn, "SELECT verified FROM test_vectors WHERE cipher_slug=?", (s,))
            atk_rows = query(conn, "SELECT COUNT(*) AS n FROM attacks WHERE cipher_slug=?", (s,))
            try:
                frontier = long_horizon_lib.get_cipher_attack_frontier(conn, s)
            except KeyError:
                frontier = {}
            out.append({
                "slug": s,
                "name": c.get("name") or s,
                "family": c.get("family") or "",
                "structure": c.get("structure") or "",
                "block_bits": c.get("block_bits"),
                "key_bits": c.get("key_bits"),
                "rounds": c.get("rounds"),
                "year": c.get("year"),
                "standard": c.get("standard") or "",
                "lifecycle_status": c.get("lifecycle_status") or "academic",
                "lifecycle_badge": c.get("lifecycle_badge") or "🔬 学术",
                "lifecycle_css": c.get("lifecycle_css") or "info",
                "lifecycle_note": c.get("lifecycle_note") or "",
                "spec": spec if isinstance(spec, dict) else {},
                "kat_total": len(kat_rows),
                "kat_verified": sum(1 for r in kat_rows if r["verified"]),
                "attack_count": int(atk_rows[0]["n"]) if atk_rows else 0,
                "repro_count": repro_by_cipher.get(s, 0),
                "frontier": frontier,
            })
        return out

    @app.route("/compare")
    def compare_page():
        conn = get_db()
        all_ciphers = [dict(r) for r in query(conn, "SELECT slug, name, family FROM ciphers ORDER BY slug")]
        raw_list = [x.strip().lower() for x in request.args.getlist("c") if x.strip()]
        if not raw_list and request.args.get("ciphers"):
            raw_list = [x.strip().lower() for x in request.args.get("ciphers", "").split(",") if x.strip()]
        if not raw_list:
            raw_list = ["aes", "sm4", "anubis", "kuznyechik"]
        items = _build_compare_items(conn, raw_list[:4])
        selected_slugs = [it["slug"] for it in items]
        return render_template(
            "compare.html",
            all_ciphers=all_ciphers,
            items=items,
            selected_slugs=selected_slugs,
            selected_csv=",".join(selected_slugs),
        )

    @app.route("/api/compare.json")
    def api_compare_json():
        conn = get_db()
        raw_list = [x.strip().lower() for x in request.args.getlist("c") if x.strip()]
        if not raw_list and request.args.get("ciphers"):
            raw_list = [x.strip().lower() for x in request.args.get("ciphers", "").split(",") if x.strip()]
        if not raw_list:
            raw_list = ["aes", "sm4", "ascon"]
        items = _build_compare_items(conn, raw_list[:6])
        return jsonify({"count": len(items), "items": items})

    _tweakey_explorer_cache = _TWEAKEY_EXPLORER_CACHE

    def _get_tweakey_data(rounds: int, refresh: bool = False) -> Dict[str, Any]:
        r = 3 if rounds <= 3 else (5 if rounds >= 5 else 4)

        def _compute() -> Dict[str, Any]:
            from ..analysis import tweakey_analyzer

            return tweakey_analyzer.audit_all_tweakey_ciphers(rounds=r, timeout=15.0)

        return _ecache.load_or_compute(
            f"tweakey_r{r}",
            ("src/symagent/analysis/tweakey_analyzer.py",),
            _compute,
            refresh=refresh,
            mem_cache=_tweakey_explorer_cache,
            mem_key=r,
        )

    @app.route("/tweakey-explorer")
    def tweakey_explorer_page():
        try:
            r = int(request.args.get("rounds", "4"))
        except ValueError:
            r = 4
        r = 3 if r <= 3 else (5 if r >= 5 else 4)
        data = _get_tweakey_data(r)
        return render_template("tweakey_explorer.html", data=data, rounds=r)

    @app.route("/api/tweakey-explorer.json")
    def api_tweakey_explorer_json():
        try:
            r = int(request.args.get("rounds", "4"))
        except ValueError:
            r = 4
        r = 3 if r <= 3 else (5 if r >= 5 else 4)
        return jsonify(_get_tweakey_data(r))

    _arx_explorer_cache = _ARX_EXPLORER_CACHE

    def _get_arx_explorer_data(refresh: bool = False) -> Dict[str, Any]:
        def _compute() -> Dict[str, Any]:
            from ..analysis import arx_dl_analyzer

            return arx_dl_analyzer.audit_all_arx_dl(samples=2048, seed=2026)

        return _ecache.load_or_compute(
            "arx_explorer",
            ("src/symagent/analysis/arx_dl_analyzer.py",),
            _compute,
            refresh=refresh,
            mem_cache=_arx_explorer_cache,
            mem_key="arx",
        )

    def _get_connectivity_data(refresh: bool = False) -> Dict[str, Any]:
        def _compute() -> Dict[str, Any]:
            from ..analysis import connectivity_analyzer

            return connectivity_analyzer.audit_all_sbox_connectivity(bits="all")

        return _ecache.load_or_compute(
            "sbox_connectivity",
            ("src/symagent/analysis/connectivity_analyzer.py",),
            _compute,
            refresh=refresh,
            mem_cache=_arx_explorer_cache,
            mem_key="conn",
        )

    @app.route("/arx-explorer")
    def arx_explorer_page():
        return render_template(
            "arx_explorer.html",
            arx=_get_arx_explorer_data(),
            conn_data=_get_connectivity_data(),
        )

    @app.route("/api/arx-explorer.json")
    def api_arx_explorer_json():
        return jsonify(_get_arx_explorer_data())

    @app.route("/api/connectivity.json")
    def api_connectivity_json():
        bits = request.args.get("bits", "all").strip().lower()
        cipher = request.args.get("cipher", "").strip().lower() or None
        if bits == "all" and not cipher:
            return jsonify(_get_connectivity_data())
        from ..analysis import connectivity_analyzer

        return jsonify(connectivity_analyzer.audit_all_sbox_connectivity(bits=bits, cipher=cipher))

    @app.route("/api/arx-calc.json")
    def api_arx_calc_json():
        from ..analysis import arx_dl_analyzer

        try:
            n = max(2, min(64, int(request.args.get("n", "16"))))
            a = int(request.args.get("a", "0x8000"), 0)
            b = int(request.args.get("b", "0x8000"), 0)
            c = int(request.args.get("c", "0x0000"), 0)
        except ValueError as exc:
            return jsonify({"error": f"invalid mask/bitwidth: {exc}"}), 400
        mask = (1 << n) - 1
        a &= mask
        b &= mask
        c &= mask
        poss, log2p = arx_dl_analyzer.xdp_add(a, b, c, n)
        nz, corr = arx_dl_analyzer.lac_add(a, b, c, n)
        return jsonify({
            "n": n,
            "a_hex": hex(a),
            "b_hex": hex(b),
            "c_hex": hex(c),
            "xdp_possible": poss,
            "xdp_log2_prob": log2p,
            "lac_nonzero": nz,
            "lac_correlation": round(corr, 8),
        })

    _impossible_zc_cache = _IMPOSSIBLE_ZC_CACHE

    def _get_impossible_zc_data(refresh: bool = False) -> Dict[str, Any]:
        def _compute() -> Dict[str, Any]:
            from ..analysis import impossible_zc_analyzer

            return impossible_zc_analyzer.audit_all_impossible_and_zc()

        return _ecache.load_or_compute(
            "impossible_zc",
            ("src/symagent/analysis/impossible_zc_analyzer.py",),
            _compute,
            refresh=refresh,
            mem_cache=_impossible_zc_cache,
            mem_key="iz",
        )

    def _get_invariant_audit_data(refresh: bool = False) -> Dict[str, Any]:
        def _compute() -> Dict[str, Any]:
            from ..analysis import invariant_subspace_prover

            return invariant_subspace_prover.audit_all_invariants()

        return _ecache.load_or_compute(
            "invariant_audit",
            ("src/symagent/analysis/invariant_subspace_prover.py",),
            _compute,
            refresh=refresh,
            mem_cache=_impossible_zc_cache,
            mem_key="inv",
        )

    def _get_slide_rx_audit_data(refresh: bool = False) -> Dict[str, Any]:
        def _compute() -> Dict[str, Any]:
            from ..analysis import algebraic_slide_prover

            return algebraic_slide_prover.audit_all_algebraic_slide_rx()

        return _ecache.load_or_compute(
            "slide_rx_audit",
            ("src/symagent/analysis/algebraic_slide_prover.py",),
            _compute,
            refresh=refresh,
            mem_cache=_impossible_zc_cache,
            mem_key="srx",
        )

    @app.route("/formal-studio")
    def formal_studio_page():
        from ..web_console import DAG_PRESETS

        return render_template(
            "formal_studio.html",
            presets=DAG_PRESETS,
            iz=_get_impossible_zc_data(),
            inv=_get_invariant_audit_data(),
            srx=_get_slide_rx_audit_data(),
        )

    @app.route("/api/impossible-zc.json")
    def api_impossible_zc_json():
        return jsonify(_get_impossible_zc_data())

    @app.route("/api/invariant-audit.json")
    def api_invariant_audit_json():
        return jsonify(_get_invariant_audit_data())

    @app.route("/api/slide-rx-audit.json")
    def api_slide_rx_audit_json():
        return jsonify(_get_slide_rx_audit_data())

    def _get_mode_lab_data(refresh: bool = False) -> Dict[str, Any]:
        if refresh or "mode_lab" not in _impossible_zc_cache:
            from ..analysis import aead_mode_security_lab

            _impossible_zc_cache["mode_lab"] = aead_mode_security_lab.run_mode_security_lab("all")
        return _impossible_zc_cache["mode_lab"]

    @app.route("/mode-lab")
    def mode_lab_page():
        return render_template("mode_lab.html", ml=_get_mode_lab_data())

    @app.route("/api/mode-lab.json")
    def api_mode_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_mode_lab_data(refresh=refresh))
        from ..analysis import aead_mode_security_lab

        return jsonify(aead_mode_security_lab.run_mode_security_lab(mode=mode))

    def _get_fpe_lab_data(refresh: bool = False) -> Dict[str, Any]:
        if refresh or "fpe_lab" not in _impossible_zc_cache:
            from ..analysis import fpe_cryptanalysis_lab

            _impossible_zc_cache["fpe_lab"] = fpe_cryptanalysis_lab.run_fpe_cryptanalysis_lab("all")
        return _impossible_zc_cache["fpe_lab"]

    @app.route("/fpe-lab")
    def fpe_lab_page():
        return render_template("fpe_lab.html", fl=_get_fpe_lab_data())

    @app.route("/api/fpe-lab.json")
    def api_fpe_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_fpe_lab_data(refresh=refresh))
        from ..analysis import fpe_cryptanalysis_lab

        return jsonify(fpe_cryptanalysis_lab.run_fpe_cryptanalysis_lab(mode=mode))

    def _get_sponge_lab_data(refresh: bool = False) -> Dict[str, Any]:
        if refresh or "sponge_lab" not in _impossible_zc_cache:
            from ..analysis import sponge_zk_cryptanalysis_lab

            _impossible_zc_cache["sponge_lab"] = sponge_zk_cryptanalysis_lab.run_sponge_zk_cryptanalysis_lab("all")
        return _impossible_zc_cache["sponge_lab"]

    @app.route("/sponge-lab")
    def sponge_lab_page():
        return render_template("sponge_lab.html", sl=_get_sponge_lab_data())

    @app.route("/api/sponge-lab.json")
    def api_sponge_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_sponge_lab_data(refresh=refresh))
        from ..analysis import sponge_zk_cryptanalysis_lab

        return jsonify(sponge_zk_cryptanalysis_lab.run_sponge_zk_cryptanalysis_lab(mode=mode))

    def _get_telecom_kdf_lab_data(refresh: bool = False) -> Dict[str, Any]:
        if refresh or "telecom_kdf_lab" not in _impossible_zc_cache:
            from ..analysis import telecom_kdf_mode_lab

            _impossible_zc_cache["telecom_kdf_lab"] = telecom_kdf_mode_lab.run_telecom_kdf_mode_lab("all")
        return _impossible_zc_cache["telecom_kdf_lab"]

    @app.route("/telecom-kdf-lab")
    def telecom_kdf_lab_page():
        return render_template("telecom_kdf_lab.html", report=_get_telecom_kdf_lab_data())

    @app.route("/api/telecom-kdf-lab.json")
    def api_telecom_kdf_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_telecom_kdf_lab_data(refresh=refresh))
        from ..analysis import telecom_kdf_mode_lab

        return jsonify(telecom_kdf_mode_lab.run_telecom_kdf_mode_lab(mode=mode))

    def _get_quantum_lab_data(refresh: bool = False) -> Dict[str, Any]:
        if refresh or "quantum_lab" not in _impossible_zc_cache:
            from ..analysis import quantum_circuit_depth_lab

            _impossible_zc_cache["quantum_lab"] = quantum_circuit_depth_lab.run_quantum_circuit_depth_lab("all")
        return _impossible_zc_cache["quantum_lab"]

    @app.route("/quantum-lab")
    def quantum_lab_page():
        return render_template("quantum_lab.html", report=_get_quantum_lab_data())

    @app.route("/api/quantum-lab.json")
    def api_quantum_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_quantum_lab_data(refresh=refresh))
        from ..analysis import quantum_circuit_depth_lab

        return jsonify(quantum_circuit_depth_lab.run_quantum_circuit_depth_lab(mode=mode))

    def _get_masking_lab_data(refresh: bool = False) -> Dict[str, Any]:
        if refresh or "masking_lab" not in _impossible_zc_cache:
            from ..analysis import sidechannel_masking_fault_lab

            _impossible_zc_cache["masking_lab"] = sidechannel_masking_fault_lab.run_sidechannel_masking_fault_lab("all")
        return _impossible_zc_cache["masking_lab"]

    @app.route("/masking-lab")
    def masking_lab_page():
        return render_template("masking_lab.html", report=_get_masking_lab_data())

    @app.route("/api/masking-lab.json")
    def api_masking_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_masking_lab_data(refresh=refresh))
        from ..analysis import sidechannel_masking_fault_lab

        return jsonify(sidechannel_masking_fault_lab.run_sidechannel_masking_fault_lab(mode=mode))

    @app.route("/api/masking-lab/trace-analyze", methods=["POST"])
    def api_masking_lab_trace_analyze():
        from ..analysis import sidechannel_masking_fault_lab

        body = request.get_json(silent=True) or {}
        csv_text = body.get("csv_text")
        if not csv_text and "file" in request.files:
            csv_text = request.files["file"].read().decode("utf-8", errors="replace")
        try:
            res = sidechannel_masking_fault_lab.analyze_power_traces(
                csv_text=csv_text,
                demo_key_byte=int(body.get("demo_key_byte", 0x2B)),
                num_traces=int(body.get("num_traces", 240)),
                num_samples=int(body.get("num_samples", 32)),
            )
            return jsonify(res)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    def _get_committing_lab_data(refresh: bool = False) -> Dict[str, Any]:
        if refresh or "committing_lab" not in _impossible_zc_cache:
            from ..analysis import key_wrap_xts_committing_lab

            _impossible_zc_cache["committing_lab"] = key_wrap_xts_committing_lab.run_key_wrap_xts_committing_lab("all")
        return _impossible_zc_cache["committing_lab"]

    @app.route("/committing-lab")
    def committing_lab_page():
        return render_template("committing_lab.html", report=_get_committing_lab_data())

    @app.route("/api/committing-lab.json")
    def api_committing_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_committing_lab_data(refresh=refresh))
        from ..analysis import key_wrap_xts_committing_lab

        return jsonify(key_wrap_xts_committing_lab.run_key_wrap_xts_committing_lab(mode=mode))

    def _get_key_recovery_lab_data(refresh: bool = False) -> Dict[str, Any]:
        def _compute() -> Dict[str, Any]:
            from ..analysis import key_recovery_stitcher

            return key_recovery_stitcher.run_key_recovery_stitching_lab("all")

        return _ecache.load_or_compute(
            "key_recovery_lab",
            ("src/symagent/analysis/key_recovery_stitcher.py", "src/symagent/analysis/spn_ciphers.py"),
            _compute,
            refresh=refresh,
            mem_cache=_impossible_zc_cache,
            mem_key="key_recovery_lab",
        )

    @app.route("/key-recovery-lab")
    def key_recovery_lab_page():
        return render_template("key_recovery_lab.html", report=_get_key_recovery_lab_data())

    @app.route("/api/key-recovery-lab.json")
    def api_key_recovery_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_key_recovery_lab_data(refresh=refresh))
        from ..analysis import key_recovery_stitcher

        return jsonify(key_recovery_stitcher.run_key_recovery_stitching_lab(mode=mode))

    @app.route("/api/key-recovery/stitch.json")
    def api_key_recovery_stitch_single():
        from ..analysis import key_recovery_stitcher

        cipher = request.args.get("cipher", "present").strip().lower()
        attack_mode = request.args.get("attack_mode", "differential").strip().lower()
        include_diagrams = request.args.get("include_diagrams", "0").strip().lower() in ("1", "true", "yes")
        try:
            dr_raw = request.args.get("dist_rounds", "").strip()
            dr = max(1, min(32, int(dr_raw))) if dr_raw else None
            ri = max(0, min(4, int(request.args.get("r_in", "1"))))
            ro = max(0, min(4, int(request.args.get("r_out", "1"))))
            res = key_recovery_stitcher.stitch_key_recovery(
                cipher, dist_rounds=dr, r_in=ri, r_out=ro, attack_mode=attack_mode
            )
            if include_diagrams:
                res["diagram_svg"] = key_recovery_stitcher.render_attack_svg(res)
                res["diagram_tikz"] = key_recovery_stitcher.render_attack_tikz(res)
            return jsonify(res)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/key-recovery/joint.json")
    def api_key_recovery_joint():
        from ..analysis import key_recovery_stitcher

        cipher = request.args.get("cipher", "present").strip().lower()
        attack_mode = request.args.get("attack_mode", "differential").strip().lower()
        sweep = request.args.get("sweep", "0").strip().lower() in ("1", "true", "yes")
        include_diagrams = request.args.get("include_diagrams", "0").strip().lower() in ("1", "true", "yes")
        try:
            tr = max(3, min(8, int(request.args.get("total_rounds", "5"))))
            if sweep:
                return jsonify(
                    key_recovery_stitcher.joint_sweep_spn_splits(cipher, total_rounds=tr, attack_mode=attack_mode)
                )
            ri = max(0, min(3, int(request.args.get("r_in", "1"))))
            ro = max(0, min(3, int(request.args.get("r_out", "1"))))
            res = key_recovery_stitcher.joint_optimize_spn_key_recovery(
                cipher, total_rounds=tr, r_in=ri, r_out=ro, attack_mode=attack_mode
            )
            if include_diagrams:
                res["diagram_svg"] = key_recovery_stitcher.render_attack_svg(res)
                res["diagram_tikz"] = key_recovery_stitcher.render_attack_tikz(res)
            return jsonify(res)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/key-recovery/sandwich.json")
    def api_key_recovery_sandwich():
        from ..analysis import key_recovery_stitcher

        c = (request.args.get("cipher") or "present").strip().lower()
        ru = max(1, min(3, int(request.args.get("r_upper", "1"))))
        rl = max(1, min(3, int(request.args.get("r_lower", "1"))))
        try:
            return jsonify(key_recovery_stitcher.evaluate_spn_sandwich_bounds(c, r_upper=ru, r_lower=rl, timeout=8.0))
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/key-recovery/diagram.<fmt>")
    def api_key_recovery_diagram(fmt: str):
        from ..analysis import key_recovery_stitcher

        cipher = request.args.get("cipher", "present").strip().lower()
        attack_mode = request.args.get("attack_mode", "differential").strip().lower()
        joint = request.args.get("joint", "0").strip().lower() in ("1", "true", "yes")
        try:
            ri = max(0, min(3, int(request.args.get("r_in", "1"))))
            ro = max(0, min(3, int(request.args.get("r_out", "1"))))
            dr_raw = request.args.get("dist_rounds", "").strip()
            dr = max(1, min(32, int(dr_raw))) if dr_raw else None
            if joint:
                tr = max(3, min(8, int(request.args.get("total_rounds") or (ri + ro + (dr or 3)))))
                res = key_recovery_stitcher.joint_optimize_spn_key_recovery(
                    cipher, total_rounds=tr, r_in=ri, r_out=ro, attack_mode=attack_mode
                )
            else:
                res = key_recovery_stitcher.stitch_key_recovery(
                    cipher, dist_rounds=dr, r_in=ri, r_out=ro, attack_mode=attack_mode
                )
            if fmt == "svg":
                return Response(key_recovery_stitcher.render_attack_svg(res), mimetype="image/svg+xml")
            if fmt == "tex":
                return Response(key_recovery_stitcher.render_attack_tikz(res), mimetype="text/plain; charset=utf-8")
            return jsonify({"error": "fmt must be svg or tex"}), 400
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    def _get_zk_algebraic_lab_data(refresh: bool = False) -> Dict[str, Any]:
        def _compute() -> Dict[str, Any]:
            from ..analysis import zk_algebraic_solver

            return zk_algebraic_solver.run_zk_algebraic_solver("all")

        return _ecache.load_or_compute(
            "zk_algebraic_lab",
            ("src/symagent/analysis/zk_algebraic_solver.py",),
            _compute,
            refresh=refresh,
            mem_cache=_impossible_zc_cache,
            mem_key="zk_algebraic_lab",
        )

    @app.route("/zk-algebraic-lab")
    def zk_algebraic_lab_page():
        return render_template("zk_algebraic_lab.html", report=_get_zk_algebraic_lab_data())

    @app.route("/api/zk-algebraic-lab.json")
    def api_zk_algebraic_lab_json():
        mode = request.args.get("mode", "all").strip().lower()
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        if mode in ("all", "", "suite"):
            return jsonify(_get_zk_algebraic_lab_data(refresh=refresh))
        from ..analysis import zk_algebraic_solver

        return jsonify(zk_algebraic_solver.run_zk_algebraic_solver(mode=mode))

    def _get_eval_bench_data(conn, refresh: bool = False) -> Dict[str, Any]:
        from .. import evals_benchmark

        ck = _sqlite_cache_key(conn)
        if not refresh and ck is not None and _DB_AUDIT_CACHE.get("eval_key") == ck:
            return _DB_AUDIT_CACHE["eval_data"]
        if not refresh:
            disk_eval = ROOT / "data" / "symagent_eval_ablation.json"
            if disk_eval.exists():
                try:
                    import json as _json

                    cached = _json.loads(disk_eval.read_text(encoding="utf-8"))
                    if isinstance(cached, dict) and cached.get("total_tasks") == 40 and cached.get("all_verified"):
                        if ck is not None:
                            _DB_AUDIT_CACHE["eval_key"] = ck
                            _DB_AUDIT_CACHE["eval_data"] = cached
                        return cached
                except Exception:
                    pass
        res = evals_benchmark.run_eval_ablation_suite(conn, record_db=False, export_paths=False)
        if ck is not None:
            _DB_AUDIT_CACHE["eval_key"] = ck
            _DB_AUDIT_CACHE["eval_data"] = res
        return res

    @app.route("/eval-bench")
    def eval_bench_page():
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        return render_template("eval_bench.html", report=_get_eval_bench_data(get_db(), refresh=refresh))

    @app.route("/api/eval-bench.json")
    def api_eval_bench_json():
        refresh = request.args.get("refresh", "0").strip() in ("1", "true", "yes")
        return jsonify(_get_eval_bench_data(get_db(), refresh=refresh))

    @app.route("/api/eval-bench/live", methods=["POST"])
    def api_eval_bench_live():
        from .. import evals_benchmark

        payload = request.get_json(silent=True) or {}
        model = str(payload.get("model") or "").strip() or None
        limit = max(1, min(12, int(payload.get("limit", 4) or 4)))
        export = bool(payload.get("export", False))
        res = evals_benchmark.run_live_llm_ablation(
            get_db(), model=model, limit=limit, export_paths=export
        )
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/formal-export.json")
    def api_formal_export_json():
        from ..analysis import model_exporter

        preset = request.args.get("preset", "speck32").strip().lower()
        try:
            rounds = max(1, min(4, int(request.args.get("rounds", "2"))))
        except ValueError:
            rounds = 2
        try:
            res = model_exporter.export_all_formats(preset, rounds=rounds, verify_live=True, include_content=True)
            return jsonify(res)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/formal-download")
    def api_formal_download():
        from flask import Response
        from ..analysis import model_exporter

        preset = request.args.get("preset", "speck32").strip().lower()
        fmt = request.args.get("fmt", "dimacs_cnf").strip().lower()
        ext_map = {"dimacs_cnf": "cnf", "smt_lib2": "smt2", "cplex_lp": "lp", "minizinc": "mzn"}
        if fmt not in ext_map:
            return jsonify({"error": f"unsupported format {fmt!r}"}), 400
        try:
            rounds = max(1, min(4, int(request.args.get("rounds", "2"))))
            res = model_exporter.export_all_formats(preset, rounds=rounds, verify_live=False, include_content=True)
            content = res["exports"][fmt]["content"]
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
        fname = f"{preset}_{rounds}r.{ext_map[fmt]}"
        return Response(
            content,
            mimetype="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    @app.route("/director")
    def director_page():
        from .. import director, prior_art, projects as projects_lib

        conn = get_db()
        presets = [
            {
                "label": "🛡️ Ascon-AEAD128 差分-线性与密钥承诺",
                "topic": "研究 NIST 标准 Ascon-AEAD128 的缩减轮条件立方、海绵碰撞与密钥承诺安全边界",
            },
            {
                "label": "🧮 Poseidon2 零知识 CICO 代数与海绵安全",
                "topic": "研究 Poseidon2 零知识哈希在素域上的 CICO 代数求根、Gröbner 复杂度与海绵域分离安全性",
            },
            {
                "label": "🧬 设计并体检轻量化 64-bit ARX 分组密码",
                "topic": "设计并安全体检一个轻量化 64-bit ARX 自定义密码方案，并与 PRESENT 密钥恢复边际横向对标",
            },
            {
                "label": "🔁 自动查重 + 动态增派转向专家（PRESENT 5r 反例）",
                "topic": "我想对 PRESENT-80 做 5 轮差分特征搜索并评估是否值得当新攻击发表，请 AI 首席研究员统筹判断并动态调整方向",
            },
        ]
        recs = prior_art.recommend_research_topics(conn, limit=6).get("recommendations") or []
        return render_template(
            "director.html",
            presets=presets,
            recommendations=recs,
            default_topic=request.args.get("topic", presets[0]["topic"]),
            autorun=(request.args.get("autorun", "") in ("1", "true", "yes")),
            initial_run_id=request.args.get("run_id", ""),
            projects_list=projects_lib.list_projects(conn, limit=30),
            history=director.list_director_runs(conn, limit=20),
        )

    @app.route("/api/director/run", methods=["POST"])
    def api_director_run():
        from .. import director

        body = request.get_json(silent=True) or {}
        topic = str(body.get("topic") or "").strip()
        if not topic:
            return jsonify({"ok": False, "error": "topic is required"}), 400
        mode = str(body.get("mode") or "auto")
        online_pa = bool(body.get("online_prior_art", True))
        max_res = int(body.get("max_researchers") or 5)
        parallel = bool(body.get("parallel", True))
        background = bool(body.get("background", False))
        try:
            if background:
                res = director.start_director_background(
                    db_path if db_path is not None else DB_PATH,
                    topic,
                    mode=mode,
                    online_prior_art=online_pa,
                    max_researchers=max_res,
                    parallel=parallel,
                )
                return jsonify(res)
            res = director.run_autonomous_research(
                get_db(),
                topic,
                mode=mode,
                online_prior_art=online_pa,
                max_researchers=max_res,
                parallel=parallel,
            )
            return jsonify(res)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/director/stream", methods=["POST"])
    def api_director_stream():
        import queue
        import threading
        from flask import Response, stream_with_context
        from .. import director

        body = request.get_json(silent=True) or {}
        topic = str(body.get("topic") or "").strip()
        parent_run_id = body.get("parent_run_id")
        followup_instruction = str(body.get("followup_instruction") or "").strip()
        if not topic and not (parent_run_id and followup_instruction):
            return jsonify({"ok": False, "error": "topic (or parent_run_id + followup_instruction) is required"}), 400
        mode = str(body.get("mode") or "auto")
        online_pa = bool(body.get("online_prior_art", True if not parent_run_id else False))
        max_res = int(body.get("max_researchers") or (4 if parent_run_id else 5))
        parallel = bool(body.get("parallel", True))

        def _invoke(wconn, cb):
            if parent_run_id and followup_instruction:
                return director.continue_autonomous_research(
                    wconn,
                    int(parent_run_id),
                    followup_instruction,
                    mode=mode,
                    online_prior_art=online_pa,
                    max_researchers=max_res,
                    parallel=parallel,
                    on_event=cb,
                )
            return director.run_autonomous_research(
                wconn,
                topic,
                mode=mode,
                online_prior_art=online_pa,
                max_researchers=max_res,
                parallel=parallel,
                on_event=cb,
            )

        def _generate():
            sconn = init_db(db_path) if db_path is not None else init_db()
            try:
                db_row = sconn.execute("PRAGMA database_list").fetchone()
                db_file = str(db_row[2] if db_row and len(db_row) >= 3 else "")
                if db_file and db_file != ":memory:":
                    ev_q: "queue.Queue[Any]" = queue.Queue()

                    def _worker() -> None:
                        wconn = init_db(Path(db_file))
                        try:
                            _invoke(wconn, ev_q.put)
                        except Exception as exc:
                            ev_q.put({"type": "error", "error": str(exc)})
                        finally:
                            wconn.close()
                            ev_q.put(None)

                    th = threading.Thread(target=_worker, daemon=True)
                    th.start()
                    while True:
                        item = ev_q.get()
                        if item is None:
                            break
                        yield f"data: {json.dumps(item, ensure_ascii=False, default=str)}\n\n"
                    th.join(timeout=5.0)
                else:
                    events: list = []
                    _invoke(sconn, events.append)
                    for ev in events:
                        yield f"data: {json.dumps(ev, ensure_ascii=False, default=str)}\n\n"
            except Exception as exc:
                yield f"data: {json.dumps({'type': 'error', 'error': str(exc)}, ensure_ascii=False)}\n\n"
            finally:
                sconn.close()

        return Response(
            stream_with_context(_generate()),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.route("/api/director/runs")
    def api_director_runs():
        from .. import director

        limit = max(1, min(100, int(request.args.get("limit", "25") or 25)))
        return jsonify({"ok": True, "items": director.list_director_runs(get_db(), limit=limit)})

    @app.route("/api/director/runs/<int:run_id>")
    def api_director_run_detail(run_id: int):
        from .. import director

        item = director.get_director_run(get_db(), run_id)
        if not item:
            return jsonify({"ok": False, "error": "director run not found"}), 404
        return jsonify(item)

    @app.route("/api/director/runs/<int:run_id>/stop", methods=["POST"])
    def api_director_run_stop(run_id: int):
        from .. import director

        res = director.stop_director_run(get_db(), run_id)
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/api/director/runs/<int:run_id>/continue", methods=["POST"])
    def api_director_run_continue(run_id: int):
        from .. import director

        body = request.get_json(silent=True) or {}
        instr = str(body.get("followup_instruction") or body.get("instruction") or "").strip()
        if not instr:
            return jsonify({"ok": False, "error": "followup_instruction is required"}), 400
        try:
            res = director.continue_autonomous_research(
                get_db(),
                run_id,
                instr,
                mode=str(body.get("mode") or "") or None,
                online_prior_art=bool(body.get("online_prior_art", False)),
                max_researchers=int(body.get("max_researchers") or 4),
                parallel=bool(body.get("parallel", True)),
            )
            return jsonify(res)
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/director/runs/<int:run_id>/retry-researcher", methods=["POST"])
    def api_director_run_retry_researcher(run_id: int):
        from .. import director

        body = request.get_json(silent=True) or {}
        rid = str(body.get("researcher_id") or "").strip()
        if not rid:
            return jsonify({"ok": False, "error": "researcher_id is required"}), 400
        try:
            res = director.retry_director_researcher(
                get_db(),
                run_id,
                rid,
                mode=str(body.get("mode") or "") or None,
            )
            return jsonify(res)
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/director/runs/<int:run_id>/attach-project", methods=["POST"])
    def api_director_run_attach_project(run_id: int):
        from .. import director

        body = request.get_json(silent=True) or {}
        raw_pid = body.get("project_id")
        pid = int(raw_pid) if raw_pid not in (None, "", 0, "0") else None
        ptitle = str(body.get("project_title") or "").strip() or None
        try:
            res = director.attach_director_run_to_project(
                get_db(),
                run_id,
                project_id=pid,
                project_title=ptitle,
            )
            return jsonify(res)
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/director/runs/<int:run_id>/report.md")
    def api_director_run_report_md(run_id: int):
        from .. import director

        item = director.get_director_run(get_db(), run_id)
        if not item:
            return jsonify({"ok": False, "error": "director run not found"}), 404
        md = str(item.get("final_report_md") or "")
        return Response(
            md,
            mimetype="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="symagent-director-{run_id}.md"'},
        )

    @app.route("/api/director/runs/<int:run_id>/bundle.zip")
    def api_director_run_bundle_zip(run_id: int):
        from .. import director

        try:
            zbytes, _meta = director.export_director_bundle_zip(get_db(), run_id)
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        return Response(
            zbytes,
            mimetype="application/zip",
            headers={"Content-Disposition": f'attachment; filename="symagent-director-{run_id}-bundle.zip"'},
        )

    @app.route("/api/director/runs/<int:run_id>/paper.tex")
    def api_director_run_paper_tex(run_id: int):
        from .. import paper_drafter

        style = (request.args.get("style") or "zh_thesis").strip().lower()
        author = (request.args.get("author") or "SymAgent Autonomous Research Team").strip()
        try:
            draft = paper_drafter.draft_paper_from_director_run(get_db(), run_id, style=style, author=author)
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return Response(
            draft["tex"],
            mimetype="application/x-tex; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="symagent-director-{run_id}-{style}.tex"'},
        )

    @app.route("/api/director/runs/<int:run_id>/overleaf.zip")
    def api_director_run_overleaf_zip(run_id: int):
        from .. import paper_drafter

        style = (request.args.get("style") or "zh_thesis").strip().lower()
        author = (request.args.get("author") or "SymAgent Autonomous Research Team").strip()
        try:
            zbytes, _meta = paper_drafter.build_overleaf_zip(get_db(), run_id, style=style, author=author)
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return Response(
            zbytes,
            mimetype="application/zip",
            headers={"Content-Disposition": f'attachment; filename="symagent-director-{run_id}-overleaf-{style}.zip"'},
        )

    @app.route("/api/director/runs/<int:run_id>/reproduce.py")
    def api_director_run_reproduce_py(run_id: int):
        from .. import director, paper_drafter

        item = director.get_director_run(get_db(), run_id)
        if not item:
            return jsonify({"ok": False, "error": "director run not found"}), 404
        script = paper_drafter.generate_reproduce_script(item)
        return Response(
            script,
            mimetype="text/x-python; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="reproduce_director_{run_id}.py"'},
        )

    @app.route("/api/autopipeline/run", methods=["POST"])
    def api_autopipeline_run():
        from .. import autopipeline

        body = request.get_json(silent=True) or {}
        raw_topics = body.get("topics")
        topics = [str(x).strip() for x in raw_topics if str(x).strip()] if isinstance(raw_topics, list) else None
        try:
            res = autopipeline.run_autopipeline(
                get_db(),
                topics=topics,
                top_n=max(1, min(4, int(body.get("top_n") or 1))),
                family=(str(body.get("family") or "").strip() or None),
                mode=str(body.get("mode") or "local"),
                online_prior_art=bool(body.get("online_prior_art", False)),
                parallel=bool(body.get("parallel", True)),
                paper_style=str(body.get("paper_style") or "zh_thesis"),
                register_watchlist=bool(body.get("register_watchlist", True)),
            )
            return jsonify(res), (200 if res.get("ok") else 400)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/research-gate")
    def research_gate_page():
        from .. import inbox_curator, prior_art, watchlist as watchlist_lib

        conn = get_db()
        presets = [
            {
                "label": "高价值前沿：Ascon-AEAD128 6r 差分-线性",
                "goal": "我想对 Ascon-AEAD128 做 6 轮差分-线性分析，看看有没有人做过、值不值得做？",
                "cipher": "ascon-aead128",
                "method": "differential-linear",
                "rounds": 6,
            },
            {
                "label": "2025–2026 新原语：HCTR2 / Neptune 方法空白",
                "goal": "评估对 HCTR2 开展不可区分与多密钥承诺安全分析有没有人做过、值不值得立项",
                "cipher": "hctr2",
                "method": "committing",
                "rounds": "",
            },
            {
                "label": "低轮基线拦截：PRESENT 5r 差分",
                "goal": "我想对 PRESENT-80 做 5 轮差分特征搜索，看看值不值得当新攻击发表",
                "cipher": "present",
                "method": "differential",
                "rounds": 5,
            },
            {
                "label": "已弃用原语拦截：DES / MD5 新攻击立项",
                "goal": "尝试对 MD5 做新的碰撞攻击立项，评估科研意义",
                "cipher": "md5",
                "method": "collision",
                "rounds": "",
            },
        ]
        recs = prior_art.recommend_research_topics(conn, limit=6).get("recommendations") or []
        triage = inbox_curator.triage_inbox_drafts(conn, limit=50)
        return render_template(
            "research_gate.html",
            presets=presets,
            recommendations=recs,
            watches=watchlist_lib.list_watches(conn, limit=30),
            inbox_drafts=triage.get("items") or [],
            inbox_triage=triage,
            default_goal=request.args.get("goal", presets[0]["goal"]),
            autorun=(request.args.get("autorun", "") in ("1", "true", "yes")),
            history=prior_art.list_recent_checks(conn, limit=15),
        )

    @app.route("/api/research-gate/recommendations")
    def api_research_gate_recommendations():
        from .. import prior_art

        family = (request.args.get("family") or "").strip() or None
        limit = max(1, min(20, int(request.args.get("limit", "8") or 8)))
        return jsonify(prior_art.recommend_research_topics(get_db(), family=family, limit=limit))

    @app.route("/api/watchlist", methods=["GET", "POST"])
    def api_watchlist():
        from .. import watchlist as watchlist_lib

        conn = get_db()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            topic = str(body.get("topic") or "").strip()
            if not topic:
                return jsonify({"ok": False, "error": "topic is required"}), 400
            try:
                item = watchlist_lib.add_watch(
                    conn,
                    topic,
                    cipher=(str(body.get("cipher") or "").strip() or None),
                    method=(str(body.get("method") or "").strip() or None),
                    since=str(body.get("since") or "2024-01-01"),
                )
                return jsonify({"ok": True, "item": item})
            except Exception as exc:
                return jsonify({"ok": False, "error": str(exc)}), 400
        limit = max(1, min(100, int(request.args.get("limit", "50") or 50)))
        items = watchlist_lib.list_watches(conn, limit=limit)
        return jsonify({"ok": True, "count": len(items), "items": items})

    @app.route("/api/watchlist/<int:watch_id>", methods=["DELETE"])
    @app.route("/api/watchlist/<int:watch_id>/delete", methods=["POST"])
    def api_watchlist_delete(watch_id: int):
        from .. import watchlist as watchlist_lib

        ok = watchlist_lib.remove_watch(get_db(), watch_id)
        return jsonify({"ok": ok, "watch_id": watch_id}), (200 if ok else 404)

    @app.route("/api/watchlist/check", methods=["POST"])
    def api_watchlist_check():
        from .. import watchlist as watchlist_lib

        body = request.get_json(silent=True) or {}
        wid = body.get("watch_id")
        res = watchlist_lib.check_watchlist(
            get_db(),
            watch_id=int(wid) if wid not in (None, "") else None,
            online=bool(body.get("online", True)),
            auto_ingest_drafts=bool(body.get("auto_ingest_drafts", False)),
        )
        return jsonify(res)

    @app.route("/api/literature/inbox")
    def api_literature_inbox():
        from .. import prior_art

        limit = max(1, min(100, int(request.args.get("limit", "50") or 50)))
        items = prior_art.list_inbox_drafts(limit=limit)
        return jsonify({"ok": True, "count": len(items), "items": items})

    @app.route("/api/literature/inbox/action", methods=["POST"])
    def api_literature_inbox_action():
        from .. import prior_art

        body = request.get_json(silent=True) or {}
        action = str(body.get("action") or "").strip().lower()
        slug = str(body.get("slug") or "").strip()
        if not slug:
            return jsonify({"ok": False, "error": "slug is required"}), 400
        if action == "approve":
            res = prior_art.approve_inbox_draft(get_db(), slug)
            return jsonify(res), (200 if res.get("ok") else 404)
        if action == "dismiss":
            res = prior_art.dismiss_inbox_draft(slug)
            return jsonify(res), (200 if res.get("ok") else 404)
        return jsonify({"ok": False, "error": "action must be 'approve' or 'dismiss'"}), 400

    @app.route("/api/literature/inbox/triage")
    def api_literature_inbox_triage():
        from .. import inbox_curator

        limit = max(1, min(100, int(request.args.get("limit", "50") or 50)))
        return jsonify(inbox_curator.triage_inbox_drafts(get_db(), limit=limit))

    @app.route("/api/literature/inbox/batch", methods=["POST"])
    def api_literature_inbox_batch():
        from .. import inbox_curator

        body = request.get_json(silent=True) or {}
        action = str(body.get("action") or "dismiss_noise").strip().lower()
        res = inbox_curator.batch_curate_inbox(get_db(), action=action)
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/director/compare")
    def api_director_compare():
        from .. import director

        a = request.args.get("a")
        b = request.args.get("b")
        if not a or not b:
            return jsonify({"ok": False, "error": "query parameters 'a' and 'b' are required"}), 400
        try:
            return jsonify(director.compare_director_runs(get_db(), int(a), int(b)))
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/activity")
    def api_activity():
        from .. import activity as activity_lib

        limit = max(1, min(50, int(request.args.get("limit", "12") or 12)))
        items = activity_lib.get_recent_activity(get_db(), limit=limit)
        return jsonify({"ok": True, "count": len(items), "items": items})

    @app.route("/api/bookmarks", methods=["GET", "POST"])
    def api_bookmarks():
        from .. import activity as activity_lib

        conn = get_db()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            kind = str(body.get("kind") or "topic")
            item_key = str(body.get("item_key") or body.get("key") or "").strip()
            title = str(body.get("title") or item_key).strip()
            url = str(body.get("url") or "/").strip()
            note = str(body.get("note") or "")
            if not item_key:
                return jsonify({"ok": False, "error": "item_key is required"}), 400
            if body.get("toggle"):
                return jsonify(activity_lib.toggle_bookmark(conn, kind=kind, item_key=item_key, title=title, url=url, note=note))
            item = activity_lib.add_bookmark(conn, kind=kind, item_key=item_key, title=title, url=url, note=note)
            return jsonify({"ok": True, "item": item})
        kind_f = (request.args.get("kind") or "").strip() or None
        items = activity_lib.list_bookmarks(conn, kind=kind_f, limit=50)
        return jsonify({"ok": True, "count": len(items), "items": items})

    @app.route("/api/bookmarks/<int:bm_id>", methods=["DELETE"])
    @app.route("/api/bookmarks/<int:bm_id>/delete", methods=["POST"])
    def api_bookmarks_delete(bm_id: int):
        from .. import activity as activity_lib

        ok = activity_lib.remove_bookmark(get_db(), bm_id)
        return jsonify({"ok": ok, "id": bm_id}), (200 if ok else 404)

    @app.route("/api/research-gate/assess", methods=["POST"])
    def api_research_gate_assess():
        from .. import prior_art

        body = request.get_json(silent=True) or {}
        goal = str(body.get("goal") or "").strip()
        if not goal:
            return jsonify({"ok": False, "error": "goal is required"}), 400
        tr = body.get("target_rounds")
        try:
            target_rounds = int(tr) if tr not in (None, "") else None
        except (TypeError, ValueError):
            target_rounds = None
        try:
            res = prior_art.assess_research_value(
                get_db(),
                goal,
                cipher=(str(body.get("cipher") or "").strip() or None),
                method=(str(body.get("method") or "").strip() or None),
                target_rounds=target_rounds,
                attack_model=(str(body.get("attack_model") or "").strip() or None),
                online=bool(body.get("online", True)),
                since=str(body.get("since") or "2018-01-01"),
                auto_ingest_drafts=bool(body.get("auto_ingest_drafts", False)),
                record=True,
            )
            res["markdown"] = prior_art.render_markdown(res)
            return jsonify(res)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.route("/api/research-gate/history")
    def api_research_gate_history():
        from .. import prior_art

        conn = get_db()
        cid = request.args.get("id")
        if cid and cid.isdigit():
            item = prior_art.get_check(conn, int(cid))
            if not item:
                return jsonify({"ok": False, "error": "not found"}), 404
            return jsonify({"ok": True, **item})
        limit = max(1, min(100, int(request.args.get("limit", "20") or 20)))
        return jsonify({"ok": True, "items": prior_art.list_recent_checks(conn, limit=limit)})

    @app.route("/api/literature/search-online", methods=["POST"])
    def api_literature_search_online():
        from .. import prior_art

        body = request.get_json(silent=True) or {}
        q = str(body.get("query") or "").strip()
        if not q:
            return jsonify({"ok": False, "error": "query is required"}), 400
        conn = get_db()
        cslug = str(body.get("cipher") or "").strip().lower() or None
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
            method=(str(body.get("method") or "").strip() or None),
            since=str(body.get("since") or "2020-01-01"),
            limit_per_source=max(1, min(10, int(body.get("limit_per_source") or 5))),
            auto_ingest_drafts=bool(body.get("auto_ingest_drafts", False)),
        )
        return jsonify({"ok": True, **res})

    @app.route("/lit-review")
    def lit_review_page():
        from urllib.parse import urlencode
        from .. import lit_review

        conn = get_db()
        ciphers_arg = (request.args.get("ciphers") or request.args.get("cipher") or "").strip()
        family_arg = (request.args.get("family") or "").strip()
        method_arg = (request.args.get("method") or "").strip()
        q_arg = (request.args.get("q") or "").strip()
        since_raw = (request.args.get("since") or "").strip()
        since_int = int(since_raw) if since_raw.isdigit() else None

        # Default to Ascon family showcase if landing cold without query params
        if not any((ciphers_arg, family_arg, method_arg, q_arg)):
            ciphers_arg = "ascon,ascon-aead128,ascon-80pq"

        review = lit_review.generate_literature_review(
            conn,
            ciphers=ciphers_arg,
            family=family_arg or None,
            method=method_arg or None,
            query_text=q_arg or None,
            since_year=since_int,
        )
        all_ciphers = [dict(r) for r in query(conn, "SELECT slug, name, family FROM ciphers ORDER BY slug")]
        families = sorted({str(c["family"]) for c in all_ciphers if c.get("family")})
        params = {
            "ciphers": ciphers_arg,
            "family": family_arg,
            "method": method_arg,
            "q": q_arg,
            "since": since_int or "",
        }
        qs_raw = urlencode({k: v for k, v in params.items() if v})
        return render_template(
            "lit_review.html",
            review=review,
            params=params,
            qs_raw=qs_raw,
            all_ciphers=all_ciphers,
            families=families,
        )

    @app.route("/api/lit-review", methods=["GET", "POST"])
    def api_lit_review():
        from .. import lit_review

        conn = get_db()
        body = request.get_json(silent=True) if request.method == "POST" else {}
        body = body or {}
        ciphers_arg = body.get("ciphers") or body.get("cipher") or request.args.get("ciphers") or request.args.get("cipher")
        family_arg = body.get("family") or request.args.get("family")
        method_arg = body.get("method") or request.args.get("method")
        q_arg = body.get("query") or body.get("q") or request.args.get("q") or request.args.get("query")
        since_raw = body.get("since_year") or body.get("since") or request.args.get("since")
        since_int = int(since_raw) if str(since_raw or "").isdigit() else None
        limit_p = int(body.get("limit_papers") or request.args.get("limit") or 40)
        res = lit_review.generate_literature_review(
            conn,
            ciphers=ciphers_arg,
            family=(str(family_arg).strip() or None) if family_arg else None,
            method=(str(method_arg).strip() or None) if method_arg else None,
            query_text=(str(q_arg).strip() or None) if q_arg else None,
            since_year=since_int,
            limit_papers=limit_p,
        )
        return jsonify(res)

    @app.route("/api/lit-review/export.bib")
    def api_lit_review_export_bib():
        from .. import lit_review

        conn = get_db()
        since_raw = (request.args.get("since") or "").strip()
        res = lit_review.generate_literature_review(
            conn,
            ciphers=request.args.get("ciphers") or request.args.get("cipher") or None,
            family=request.args.get("family") or None,
            method=request.args.get("method") or None,
            query_text=request.args.get("q") or request.args.get("query") or None,
            since_year=int(since_raw) if since_raw.isdigit() else None,
        )
        return Response(
            res["bibtex"],
            mimetype="application/x-bibtex; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="related_work.bib"'},
        )

    @app.route("/api/lit-review/export.md")
    def api_lit_review_export_md():
        from .. import lit_review

        conn = get_db()
        since_raw = (request.args.get("since") or "").strip()
        res = lit_review.generate_literature_review(
            conn,
            ciphers=request.args.get("ciphers") or request.args.get("cipher") or None,
            family=request.args.get("family") or None,
            method=request.args.get("method") or None,
            query_text=request.args.get("q") or request.args.get("query") or None,
            since_year=int(since_raw) if since_raw.isdigit() else None,
        )
        return Response(
            res["markdown"],
            mimetype="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="literature_review.md"'},
        )

    @app.route("/projects")
    def projects_page():
        from .. import projects as _proj

        conn = get_db()
        items = _proj.list_projects(conn, limit=100)
        return render_template("projects.html", projects=items)

    @app.route("/projects/<int:project_id>")
    def project_detail_page(project_id: int):
        from .. import director as _dir, projects as _proj

        conn = get_db()
        proj = _proj.get_project(conn, project_id)
        if not proj:
            abort(404)
        recent_runs = _dir.list_director_runs(conn, limit=8)
        return render_template("project_detail.html", project=proj, recent_director_runs=recent_runs)

    @app.route("/api/projects", methods=["GET", "POST"])
    def api_projects():
        from .. import projects as _proj

        conn = get_db()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            res = _proj.create_project(
                conn,
                str(body.get("title") or ""),
                description=str(body.get("description") or ""),
                target_ciphers=body.get("target_ciphers"),
                tags=body.get("tags") or [],
                notes_md=str(body.get("notes_md") or ""),
                status=str(body.get("status") or "active"),
            )
            return jsonify(res), (201 if res.get("ok") else 400)
        status_filter = (request.args.get("status") or "").strip() or None
        items = _proj.list_projects(conn, status=status_filter, limit=100)
        return jsonify({"ok": True, "count": len(items), "projects": items})

    @app.route("/api/projects/<int:project_id>", methods=["GET", "PATCH", "DELETE"])
    def api_project_detail(project_id: int):
        from .. import projects as _proj

        conn = get_db()
        if request.method == "DELETE":
            res = _proj.delete_project(conn, project_id)
            return jsonify(res), (200 if res.get("ok") else 404)
        if request.method == "PATCH":
            body = request.get_json(silent=True) or {}
            res = _proj.update_project(
                conn,
                project_id,
                title=body.get("title"),
                description=body.get("description"),
                status=body.get("status"),
                target_ciphers=body.get("target_ciphers"),
                notes_md=body.get("notes_md"),
            )
            return jsonify(res), (200 if res.get("ok") else 404)
        proj = _proj.get_project(conn, project_id)
        if not proj:
            return jsonify({"ok": False, "error": "not found"}), 404
        return jsonify({"ok": True, "project": proj})

    @app.route("/api/projects/<int:project_id>/items", methods=["POST"])
    def api_project_attach_item(project_id: int):
        from .. import projects as _proj

        conn = get_db()
        body = request.get_json(silent=True) or {}
        res = _proj.attach_item(
            conn,
            project_id,
            kind=str(body.get("kind") or ""),
            item_ref=str(body.get("item_ref") or ""),
            title=str(body.get("title") or ""),
            url=str(body.get("url") or ""),
            meta=body.get("meta") if isinstance(body.get("meta"), dict) else {},
        )
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/projects/<int:project_id>/items/<int:item_id>/delete", methods=["POST", "DELETE"])
    def api_project_detach_item(project_id: int, item_id: int):
        from .. import projects as _proj

        conn = get_db()
        res = _proj.detach_item(conn, project_id, item_id)
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/api/projects/<int:project_id>/bundle.zip")
    def api_project_bundle_zip(project_id: int):
        from .. import projects as _proj

        conn = get_db()
        style = (request.args.get("style") or "zh_thesis").strip()
        try:
            blob = _proj.export_project_bundle_zip(conn, project_id, paper_style=style)
        except KeyError:
            abort(404)
        return Response(
            blob,
            mimetype="application/zip",
            headers={"Content-Disposition": f'attachment; filename="symagent_project_{project_id}.zip"'},
        )

    @app.route("/api/notifications")
    def api_notifications():
        from .. import notifications

        conn = get_db()
        return jsonify(notifications.get_live_notifications(conn))

    @app.route("/api/gaps")
    def api_gaps():
        from .. import notifications

        conn = get_db()
        limit = max(3, min(30, int(request.args.get("limit", "10") or 10)))
        return jsonify(notifications.hunt_kb_and_research_gaps(conn, limit=limit))

    @app.route("/api/usage/budget")
    def api_usage_budget():
        from .. import usage as _usage

        conn = get_db()
        st = _usage.check_budget_status(conn)
        est_chat = _usage.estimate_director_run_cost_usd(researchers=5, model="deepseek-chat")
        est_reasoner = _usage.estimate_director_run_cost_usd(researchers=5, model="deepseek-reasoner")
        return jsonify({"ok": True, "budget": st, "preflight_estimates": {"deepseek-chat": est_chat, "deepseek-reasoner": est_reasoner}})

    @app.route("/api/usage/simulate")
    def api_usage_simulate():
        from .. import usage as _usage

        conn = get_db()
        researchers = max(1, min(12, int(request.args.get("researchers", "5") or 5)))
        rounds = max(1, min(10, int(request.args.get("rounds", "3") or 3)))
        model = str(request.args.get("model") or "deepseek-chat").strip() or "deepseek-chat"
        try:
            cache_rate = float(request.args.get("cache_hit_rate", "0.65") or 0.65)
        except ValueError:
            cache_rate = 0.65
        if cache_rate > 1.0:
            cache_rate = cache_rate / 100.0
        cache_rate = max(0.0, min(0.95, cache_rate))

        primary = _usage.estimate_director_run_cost_usd(
            researchers=researchers,
            rounds_per_researcher=rounds,
            model=model,
            cache_hit_rate=cache_rate,
        )
        alt_model = "deepseek-reasoner" if "reasoner" not in model.lower() else "deepseek-chat"
        compare = _usage.estimate_director_run_cost_usd(
            researchers=researchers,
            rounds_per_researcher=rounds,
            model=alt_model,
            cache_hit_rate=cache_rate,
        )
        budget = _usage.check_budget_status(conn)
        rem_cap = budget.get("remaining_total_usd")
        within_budget = True if rem_cap is None else (primary["estimated_cost_usd"] <= float(rem_cap))
        return jsonify({
            "ok": True,
            "estimate": primary,
            "comparison": compare,
            "budget": budget,
            "within_budget": within_budget,
        })

    @app.route("/api/scorecard/export.md")
    def api_scorecard_export_md():
        from .. import scorecard as _sc

        conn = get_db()
        md = _sc.to_markdown(_sc.build(conn, include_graph=False))
        return Response(
            md,
            mimetype="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="symagent_scorecard.md"'},
        )

    @app.route("/api/scorecard/export.tex")
    def api_scorecard_export_tex():
        from .. import scorecard as _sc

        conn = get_db()
        tex = _sc.to_latex_table(_sc.build(conn, include_graph=False))
        return Response(
            tex,
            mimetype="application/x-tex; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="symagent_scorecard.tex"'},
        )

    @app.route("/heatmap")
    def heatmap_page():
        from .. import heatmap as _hm

        conn = get_db()
        return render_template("heatmap.html", report=_hm.build_security_heatmap(conn))

    @app.route("/api/heatmap")
    def api_heatmap():
        from .. import heatmap as _hm

        conn = get_db()
        return jsonify(_hm.build_security_heatmap(conn))

    @app.route("/api/heatmap.csv")
    def api_heatmap_csv():
        from .. import heatmap as _hm

        conn = get_db()
        csv_txt = _hm.to_csv(_hm.build_security_heatmap(conn))
        return Response(
            csv_txt,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="symagent_security_heatmap.csv"'},
        )

    @app.route("/api/heatmap.tex")
    def api_heatmap_tex():
        from .. import heatmap as _hm

        conn = get_db()
        tex = _hm.to_latex_table(_hm.build_security_heatmap(conn))
        return Response(
            tex,
            mimetype="application/x-tex; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="symagent_security_heatmap.tex"'},
        )

    @app.route("/playground")
    def playground_page():
        from .. import kb_dispatch as _kbd, playground as _pg

        conn = get_db()
        all_ciphers = _pg.list_playground_ciphers(conn)
        raw_sel = (request.args.get("cipher") or "present").strip()
        sel = raw_sel.lower()
        valid_slugs = {c["slug"] for c in all_ciphers}
        if sel not in valid_slugs and raw_sel:
            res = _kbd.resolve_cipher_slug(conn, raw_sel)
            if res.get("ok") and float(res.get("confidence") or 0) >= 0.85 and res["slug"] in valid_slugs:
                sel = str(res["slug"])
        if sel not in valid_slugs and all_ciphers:
            sel = all_ciphers[0]["slug"]
        return render_template("playground.html", all_ciphers=all_ciphers, selected_slug=sel)

    @app.route("/api/playground/defaults/<slug>")
    def api_playground_defaults(slug: str):
        from .. import playground as _pg

        conn = get_db()
        res = _pg.get_cipher_playground_defaults(conn, slug)
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/api/playground/run", methods=["POST"])
    def api_playground_run():
        from .. import playground as _pg

        body = request.get_json(silent=True) or {}
        slug = str(body.get("cipher") or request.args.get("cipher") or "present").strip().lower()
        conn = get_db()
        res = _pg.run_cipher_playground(
            conn,
            slug,
            key_hex=body.get("key_hex"),
            iv_hex=body.get("iv_hex"),
            plaintext_hex=body.get("plaintext_hex"),
            variant=body.get("variant"),
            counter=body.get("counter"),
            flip_target=str(body.get("flip_target") or "plaintext"),
            flip_bit=int(body.get("flip_bit") or 0),
            sweep_bits=int(body.get("sweep_bits") or 0),
        )
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/portfolio")
    def portfolio_page():
        from .. import portfolio as _pf

        conn = get_db()
        preset_param = (request.args.get("preset") or "").strip().lower()
        ciphers_param = (request.args.get("ciphers") or "").strip()
        rep = _pf.assess_cipher_portfolio(
            conn,
            portfolio=preset_param or None,
            ciphers=ciphers_param or None,
            run_kats=True,
        )
        selected_csv = ",".join(it["slug"] for it in rep["items"][:4])
        return render_template(
            "portfolio.html",
            report=rep,
            portfolios=_pf.list_portfolios(),
            preset_param=preset_param or rep["portfolio"]["id"],
            ciphers_param=ciphers_param,
            selected_csv=selected_csv,
        )

    @app.route("/api/portfolio")
    def api_portfolio():
        from .. import portfolio as _pf

        conn = get_db()
        preset_param = (request.args.get("preset") or "").strip().lower()
        ciphers_param = (request.args.get("ciphers") or "").strip()
        run_kats = (request.args.get("run_kats") or "1").strip().lower() not in ("0", "false", "no")
        rep = _pf.assess_cipher_portfolio(
            conn,
            portfolio=preset_param or None,
            ciphers=ciphers_param or None,
            run_kats=run_kats,
        )
        rep["available_portfolios"] = _pf.list_portfolios()
        return jsonify(rep)

    @app.route("/api/portfolio.csv")
    def api_portfolio_csv():
        from .. import portfolio as _pf

        conn = get_db()
        rep = _pf.assess_cipher_portfolio(
            conn,
            portfolio=(request.args.get("preset") or "").strip().lower() or None,
            ciphers=(request.args.get("ciphers") or "").strip() or None,
            run_kats=True,
        )
        return Response(
            _pf.to_csv(rep),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="symagent_portfolio_{rep["portfolio"]["id"]}.csv"'},
        )

    @app.route("/api/portfolio.tex")
    def api_portfolio_tex():
        from .. import portfolio as _pf

        conn = get_db()
        rep = _pf.assess_cipher_portfolio(
            conn,
            portfolio=(request.args.get("preset") or "").strip().lower() or None,
            ciphers=(request.args.get("ciphers") or "").strip() or None,
            run_kats=True,
        )
        return Response(
            _pf.to_latex_table(rep),
            mimetype="application/x-tex; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="symagent_portfolio_{rep["portfolio"]["id"]}.tex"'},
        )

    @app.route("/health")
    def health():
        return jsonify({"ok": True, "platform": cfg["platform"]["name"]})

    return app


def run_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    debug: bool = False,
    open_browser: bool = False,
) -> None:
    import threading
    import webbrowser

    # Zero-config auto-bootstrap: if SQLite KB is empty on first launch, ingest automatically
    _boot_conn = init_db()
    try:
        kb.ensure_kb_initialized(_boot_conn, verbose=True)
    finally:
        _boot_conn.close()

    app = create_app()
    url = f"http://{host}:{port}"
    print(f"SymAgent Web 工作台已启动: {url}")
    print(f"  🏛️ AI 科研团队统筹: {url}/director")
    print(f"  🧭 查重推荐与监控:  {url}/research-gate")
    print(f"  ✨ 智能副驾:        {url}/copilot")
    print(f"  🎛️ 可视化工作台:    {url}/workbench")
    print(f"  ⌨️ 网页命令行:      {url}/console")
    print("  （按 Ctrl+C 停止服务）")
    if open_browser:
        t = threading.Timer(0.9, lambda: webbrowser.open(url))
        t.daemon = True
        t.start()
    app.run(host=host, port=port, debug=debug, use_reloader=False)
