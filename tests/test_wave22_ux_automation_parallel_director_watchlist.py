"""Wave-22 Tests: User Convenience & End-to-End Automation Upgrades.

Covers:
1. Zero-config auto-init (`kb.ensure_kb_initialized` bootstraps empty SQLite once, idempotent on re-call).
2. AI Research Topic Recommender (`prior_art.recommend_research_topics` — excludes deprecated/broken ciphers, family filter).
3. 1-Click Literature Draft Inbox Triage (`list_inbox_drafts`, `approve_inbox_draft` -> user.yaml + SQLite, `dismiss_inbox_draft`).
4. Automated Anti-Scoop Research Watchlist (`watchlist.py` CRUD + mocked online alert detection & draft capture).
5. Upgraded AI Research Director:
   - Parallel DAG wave execution (`parallel=True`, `parallel_waves_run >= 1`, `parallel_wave_started` event);
   - Multi-round research continuation (`continue_autonomous_research` inheriting parent blackboard);
   - Thread-safe stop (`stop_director_run`);
   - 1-Click Publication ZIP Bundle (`export_director_bundle_zip`: `report.md`, `prior_art_gate.json`,
     `team_roster_and_decisions.json`, `blackboard.md`, `diagrams/*.svg`, `diagrams/*.tex`, `MANIFEST.md`).
6. Unified Zero-Friction Web UX (`/`, `/director`, `/research-gate`, `/settings`) & 11 new REST endpoints,
   CLI commands (`recommend-topics`, `watch`, `inbox`, `director --continue/--no-parallel/--export-zip`),
   Agent Tool #87 (`recommend_research_topics`, DeepSeek routing <= 35), and MCP Server 2.8 (52 tools).
"""

from __future__ import annotations

import io
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from symagent import cli, director, kb, literature, mcp_server, prior_art, watchlist
from symagent.agent import loop as loop_lib
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db, query_one
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def seeded_db_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("wave22_base") / "template.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, base)
        init_db(base).close()
    else:
        conn = init_db(base)
        kb.ingest_all(conn)
        conn.close()
    return base


def _clone_db(tmp_path: Path, template_db: Path):
    db_path = tmp_path / "wave22.sqlite3"
    shutil.copy2(template_db, db_path)
    conn = init_db(db_path)
    return db_path, conn


def test_zero_config_auto_init_idempotent(tmp_path: Path):
    fresh = tmp_path / "brand_new.sqlite3"
    conn = init_db(fresh)
    try:
        assert int(conn.execute("SELECT COUNT(*) FROM ciphers").fetchone()[0]) == 0
        bootstrapped = kb.ensure_kb_initialized(conn, verbose=False)
        assert bootstrapped is True
        assert int(conn.execute("SELECT COUNT(*) FROM ciphers").fetchone()[0]) >= 350
        assert int(conn.execute("SELECT COUNT(*) FROM papers").fetchone()[0]) >= 1000
        # Second call is a fast no-op
        assert kb.ensure_kb_initialized(conn, verbose=False) is False
    finally:
        conn.close()


def test_ai_topic_recommender_filters_deprecated_and_supports_family(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        res = prior_art.recommend_research_topics(conn, limit=8)
        assert res["ok"] is True
        recs = res["recommendations"]
        assert len(recs) >= 6
        scores = [r["opportunity_score"] for r in recs]
        assert scores == sorted(scores, reverse=True)
        for r in recs:
            assert r["cipher_slug"] not in {"md5", "sha1", "des", "rc4", "a51"}
            assert r["suggested_topic"] and r["rationale"]

        aead_res = prior_art.recommend_research_topics(conn, family="aead", limit=4)
        assert aead_res["ok"] is True
        assert len(aead_res["recommendations"]) >= 1
        assert all(r["family"] == "aead" for r in aead_res["recommendations"])
    finally:
        conn.close()


def test_one_click_inbox_draft_triage(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        inbox_p = tmp_path / "inbox.yaml"
        user_p = tmp_path / "user.yaml"
        literature._write_papers(
            inbox_p,
            [
                {
                    "slug": "wave22-approve-draft",
                    "title": "New 7-Round Differential-Linear Analysis of Ascon-AEAD128",
                    "authors": "A. Researcher, B. Cryptanalyst",
                    "year": 2026,
                    "venue": "IACR ePrint",
                    "category": "inbox",
                    "url": "https://eprint.iacr.org/2026/9991",
                    "tags": ["inbox", "online-discovered"],
                    "status": "draft",
                },
                {
                    "slug": "wave22-dismiss-draft",
                    "title": "Unrelated Noise Paper",
                    "authors": "N. Noise",
                    "year": 2025,
                    "venue": "arXiv",
                    "category": "inbox",
                    "url": "https://arxiv.org/abs/2501.00001",
                    "tags": ["inbox"],
                    "status": "draft",
                },
            ],
        )

        drafts = prior_art.list_inbox_drafts(inbox_path=inbox_p)
        assert len(drafts) == 2

        ap = prior_art.approve_inbox_draft(conn, "wave22-approve-draft", inbox_path=inbox_p, user_path=user_p)
        assert ap["ok"] is True and ap["ingested_to_db"] is True and ap["remaining_drafts"] == 1
        db_row = query_one(conn, "SELECT slug, status, title FROM papers WHERE slug=?", ("wave22-approve-draft",))
        assert db_row is not None and db_row["status"] == "user"
        assert len(literature._load_papers(user_p)) == 1

        dm = prior_art.dismiss_inbox_draft("wave22-dismiss-draft", inbox_path=inbox_p)
        assert dm["ok"] is True and dm["remaining_drafts"] == 0
        assert len(prior_art.list_inbox_drafts(inbox_path=inbox_p)) == 0
    finally:
        conn.close()


def test_watchlist_crud_and_anti_scoop_alert_detection(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        w = watchlist.add_watch(conn, "Ascon-AEAD128 differential-linear analysis", since="2025-01-01")
        assert w["id"] >= 1
        assert w["cipher_slug"] in ("ascon-aead128", "ascon")
        assert len(watchlist.list_watches(conn)) == 1

        def _fake_eprint(query: str, since: str, limit: int):
            return [
                {
                    "title": "Brand-New 7-Round Conditional Differential-Linear Cryptanalysis on Ascon-AEAD128",
                    "authors": ["Test Author"],
                    "year": 2026,
                    "venue": "IACR ePrint 2026/8888",
                    "url": "https://eprint.iacr.org/2026/8888",
                    "abstract": "We break 7 rounds of Ascon-AEAD128 using differential-linear distinguishers.",
                    "source": "eprint",
                }
            ]

        inbox_p = tmp_path / "wl_inbox.yaml"
        chk = watchlist.check_watchlist(
            conn,
            online=True,
            auto_ingest_drafts=True,
            sources=[("eprint", _fake_eprint)],
            inbox_path=inbox_p,
        )
        assert chk["ok"] is True
        assert chk["checked_count"] == 1
        assert chk["total_new_alerts"] == 1
        assert chk["total_drafts_added"] == 1

        updated = watchlist.get_watch(conn, w["id"])
        assert updated is not None and updated["last_new_count"] == 1
        assert len(prior_art.list_inbox_drafts(inbox_path=inbox_p)) == 1

        assert watchlist.remove_watch(conn, w["id"]) is True
        assert watchlist.list_watches(conn) == []
    finally:
        conn.close()


def test_director_parallel_waves_continue_stop_and_zip_bundle(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        events = []
        res = director.run_autonomous_research(
            conn,
            "研究 PRESENT-80 密钥恢复与差分安全边界",
            mode="local",
            online_prior_art=False,
            parallel=True,
            workspace=tmp_path / "ws_par",
            on_event=events.append,
        )
        assert res["ok"] is True
        assert res["status"] == "completed"
        assert res["parallel_waves_run"] >= 1
        assert any(e.get("type") == "parallel_wave_started" for e in events)
        assert len(res["diagrams"]) >= 1

        # Verify persisted diagrams survive reload
        reloaded = director.get_director_run(conn, res["id"])
        assert reloaded is not None and len(reloaded.get("diagrams") or []) >= 1

        # Publication-ready ZIP bundle
        zbytes, meta = director.export_director_bundle_zip(conn, res["id"])
        assert meta["ok"] is True and meta["files_count"] >= 6
        with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
            names = set(zf.namelist())
            for req in ("report.md", "prior_art_gate.json", "team_roster_and_decisions.json", "blackboard.md", "MANIFEST.md"):
                assert req in names
            assert any(n.startswith("diagrams/") and n.endswith(".svg") for n in names)
            assert any(n.startswith("diagrams/") and n.endswith(".tex") for n in names)

        # Round-2 continuation inherits Round-1 blackboard
        cont = director.continue_autonomous_research(
            conn,
            res["id"],
            "把区分器向前推进 1 轮并重点核查 S 盒与量子深度",
            mode="local",
            online_prior_art=False,
            parallel=True,
            workspace=tmp_path / "ws_cont",
        )
        assert cont["ok"] is True and cont["status"] == "completed"
        assert cont["charter"]["parent_run_id"] == res["id"]
        assert any(f"[前轮 #{res['id']}]" in str(b.get("researcher_name")) for b in cont["blackboard"])

        # Stop endpoint idempotent on finished run
        st = director.stop_director_run(conn, res["id"])
        assert st["ok"] is True
    finally:
        conn.close()


def test_web_ux_apis_cli_agent_87_and_mcp_52(tmp_path: Path, seeded_db_template: Path):
    db_path, conn = _clone_db(tmp_path, seeded_db_template)
    conn.close()

    app = create_app(db_path=db_path)
    client = app.test_client()

    # 1. Homepage One-Box Smart Launcher
    r_home = client.get("/")
    assert r_home.status_code == 200
    home_html = r_home.get_data(as_text=True)
    assert "hero-go-director" in home_html and "hero-go-gate" in home_html and "/director" in home_html

    # 2. /director, /research-gate, /settings UX upgrades
    r_dir = client.get("/director?topic=Ascon&autorun=1")
    assert r_dir.status_code == 200
    dir_html = r_dir.get_data(as_text=True)
    assert "dir-parallel" in dir_html and "dir-stop" in dir_html and "dir-followup-form" in dir_html
    assert "const AUTORUN = true" in dir_html

    r_rg = client.get("/research-gate?goal=Ascon&autorun=1")
    assert r_rg.status_code == 200
    rg_html = r_rg.get_data(as_text=True)
    assert "wl-add-form" in rg_html and "inbox" in rg_html and "const AUTORUN = true" in rg_html

    r_set = client.get("/settings")
    assert r_set.status_code == 200
    set_html = r_set.get_data(as_text=True)
    assert "工具动态" in set_html and "btn-preset-deepseek" in set_html

    # 3. Topic recommendations, Watchlist & Inbox REST APIs
    r_rec = client.get("/api/research-gate/recommendations?limit=5")
    assert r_rec.status_code == 200 and r_rec.get_json()["count"] >= 4

    r_wl_add = client.post("/api/watchlist", json={"topic": "HCTR2 committing security"})
    assert r_wl_add.status_code == 200
    wid = r_wl_add.get_json()["item"]["id"]
    assert client.get("/api/watchlist").get_json()["count"] == 1
    assert client.post("/api/watchlist/check", json={"watch_id": wid, "online": False}).get_json()["checked_count"] == 1
    assert client.delete(f"/api/watchlist/{wid}").status_code == 200

    assert client.get("/api/literature/inbox").status_code == 200

    # 4. Director Run + Report + ZIP + Continue + Stop APIs
    r_run = client.post(
        "/api/director/run",
        json={"topic": "研究 Poseidon2 CICO 代数安全性", "mode": "local", "online_prior_art": False, "parallel": True},
    )
    assert r_run.status_code == 200
    rid = r_run.get_json()["id"]

    r_md = client.get(f"/api/director/runs/{rid}/report.md")
    assert r_md.status_code == 200 and "AI 首席研究员" in r_md.get_data(as_text=True)

    r_zip = client.get(f"/api/director/runs/{rid}/bundle.zip")
    assert r_zip.status_code == 200 and r_zip.content_type == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r_zip.data), "r") as zf:
        assert "report.md" in zf.namelist() and "MANIFEST.md" in zf.namelist()

    r_cont = client.post(
        f"/api/director/runs/{rid}/continue",
        json={"followup_instruction": "补充海绵安全边界核验", "mode": "local", "online_prior_art": False},
    )
    assert r_cont.status_code == 200 and r_cont.get_json()["charter"]["parent_run_id"] == rid

    assert client.post(f"/api/director/runs/{rid}/stop").status_code == 200

    # 5. CLI subcommands
    parser = cli.build_parser()
    choices = parser._subparsers._group_actions[0].choices
    for cmd_name in ("recommend-topics", "watch", "inbox", "director", "auto-team"):
        assert cmd_name in choices

    # 6. Agent >= 87 tools + DeepSeek compact routing <= 35
    tool_names = {t["function"]["name"] for t in tools_lib.TOOL_SCHEMAS}
    assert len(tools_lib.TOOL_SCHEMAS) >= 87
    assert "recommend_research_topics" in tool_names
    assert "recommend_research_topics" in loop_lib.SYSTEM_PROMPT
    routed_solver, _ = tools_lib.route_tool_schemas("分析 PRESENT 的差分和 S 盒", tools_lib.TOOL_SCHEMAS)
    assert len(routed_solver) <= 35

    # 7. MCP Server >= 52 native tools
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 52
    assert "symagent_recommend_research_topics" in mcp_names
    assert "symagent_watchlist_check" in mcp_names

    rec_call = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_recommend_research_topics", "arguments": {"limit": 4}},
        },
        db_path=db_path,
    )
    assert rec_call["result"]["isError"] is False
    rec_data = json.loads(rec_call["result"]["content"][0]["text"])
    assert rec_data["ok"] is True and rec_data["count"] == 4
