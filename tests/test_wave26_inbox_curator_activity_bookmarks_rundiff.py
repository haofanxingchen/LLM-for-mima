"""Wave-26 Tests: Smart AI Inbox Curator (relevance scoring, KB duplicate detection, batch triage),
Unified Cross-Module Activity Timeline & Persistent Bookmarks (with Ctrl+K surfacing),
Side-by-Side Director Run Diff Comparator, CLI `inbox triage`, and MCP Tool #56 (`symagent_inbox_triage`).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from symagent import activity, cli, director, inbox_curator, kb, literature, mcp_server
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def seeded_db_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("wave26_base") / "template.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, base)
        init_db(base).close()
    else:
        conn = init_db(base)
        kb.ingest_all(conn)
        conn.close()
    return base


def _clone_db(tmp_path: Path, template_db: Path):
    db_path = tmp_path / "wave26.sqlite3"
    shutil.copy2(template_db, db_path)
    conn = init_db(db_path)
    return db_path, conn


def test_inbox_curator_scores_dedups_and_batch_curates(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        existing = conn.execute("SELECT slug, title, url FROM papers WHERE COALESCE(status, 'seed') != 'draft' LIMIT 1").fetchone()
        inbox_p = tmp_path / "inbox.yaml"
        user_p = tmp_path / "user.yaml"
        literature._write_papers(
            inbox_p,
            [
                {
                    "slug": "wave26-high-value-ascon",
                    "title": "Improved 7-Round Differential-Linear Key Recovery on Ascon-AEAD128",
                    "authors": "A. Analyst",
                    "year": 2026,
                    "venue": "IACR ePrint",
                    "url": "https://eprint.iacr.org/2026/77777",
                    "abstract": "We present a 7-round differential-linear distinguisher and key recovery on Ascon AEAD using MILP and CP-SAT.",
                    "tags": ["inbox"],
                    "status": "draft",
                },
                {
                    "slug": "wave26-duplicate-paper",
                    "title": str(existing["title"]),
                    "authors": "Dup Author",
                    "year": 2024,
                    "venue": "ePrint",
                    "url": str(existing["url"] or ""),
                    "tags": ["inbox"],
                    "status": "draft",
                },
                {
                    "slug": "wave26-offtopic-noise",
                    "title": "Lattice Sieve Algorithms and LLM Watermarking via Reed-Solomon Codes",
                    "authors": "N. Noise",
                    "year": 2026,
                    "venue": "arXiv",
                    "url": "https://arxiv.org/abs/2611.99999",
                    "abstract": "Concrete analysis of lattice 3 and 4-sieves and Reed-Solomon LLM watermarking.",
                    "tags": ["inbox"],
                    "status": "draft",
                },
            ],
        )

        tri = inbox_curator.triage_inbox_drafts(conn, inbox_path=inbox_p)
        assert tri["ok"] is True and tri["total"] == 3
        by_slug = {x["slug"]: x for x in tri["items"]}
        assert by_slug["wave26-high-value-ascon"]["triage_verdict"] == "RECOMMEND_APPROVE"
        assert by_slug["wave26-high-value-ascon"]["relevance_score"] >= 55
        assert by_slug["wave26-duplicate-paper"]["triage_verdict"] == "DUPLICATE_IN_KB"
        assert by_slug["wave26-offtopic-noise"]["triage_verdict"] == "LIKELY_OFFTOPIC"

        # Batch dismiss noise & duplicates
        dm = inbox_curator.batch_curate_inbox(conn, action="dismiss_noise", inbox_path=inbox_p, user_path=user_p)
        assert dm["ok"] is True and dm["processed_count"] == 2 and dm["remaining_drafts"] == 1

        # Batch approve remaining high-relevance paper
        ap = inbox_curator.batch_curate_inbox(conn, action="approve_recommended", inbox_path=inbox_p, user_path=user_p)
        assert ap["ok"] is True and ap["processed_count"] == 1 and ap["remaining_drafts"] == 0
        row = conn.execute("SELECT slug, category, subcategory FROM papers WHERE slug='wave26-high-value-ascon'").fetchone()
        assert row is not None and row["category"] in ("1.1", "1.2", "1.3")
    finally:
        conn.close()


def test_bookmarks_activity_feed_and_director_run_compare(tmp_path: Path, seeded_db_template: Path):
    db_path, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        # Bookmarks toggle & list
        t1 = activity.toggle_bookmark(conn, kind="cipher", item_key="ascon-aead128", title="Ascon-AEAD128", url="/ciphers/ascon-aead128")
        assert t1["ok"] is True and t1["starred"] is True
        assert len(activity.list_bookmarks(conn)) == 1

        # Run two Director studies (Run A + Round-2 continuation Run B) and compare side-by-side
        ra = director.run_autonomous_research(
            conn, "研究 Poseidon2 CICO 代数安全性", mode="local", online_prior_art=False, parallel=True, workspace=tmp_path / "ws_a"
        )
        rb = director.continue_autonomous_research(
            conn, ra["id"], "深入评估海绵域分离与量子安全边界", mode="local", online_prior_art=False, parallel=True, workspace=tmp_path / "ws_b"
        )
        cmp_res = director.compare_director_runs(conn, ra["id"], rb["id"])
        assert cmp_res["ok"] is True
        assert cmp_res["diff"]["is_continuation_pair"] is True
        assert cmp_res["run_a"]["id"] == ra["id"] and cmp_res["run_b"]["id"] == rb["id"]

        # Unified activity timeline surfaces the Director runs
        feed = activity.get_recent_activity(conn, limit=10)
        assert any(it["kind"] == "director" for it in feed)
    finally:
        conn.close()

    # Web APIs & UI checks
    client = create_app(db_path=db_path).test_client()

    r_home = client.get("/")
    assert r_home.status_code == 200
    h = r_home.get_data(as_text=True)
    assert "跨模块最近研究动态" in h and "Ascon-AEAD128" in h

    r_qj = client.get("/api/quick-jump?q=ascon")
    assert r_qj.status_code == 200
    assert any(it["kind"] == "bookmark" for it in r_qj.get_json()["items"])

    r_c = client.get("/ciphers/ascon-aead128")
    assert r_c.status_code == 200 and "★ 已收藏" in r_c.get_data(as_text=True)

    r_rg = client.get("/research-gate")
    assert r_rg.status_code == 200 and "inbox-batch-btn" in r_rg.get_data(as_text=True)

    r_dir = client.get("/director")
    assert r_dir.status_code == 200 and "cmp-runs-btn" in r_dir.get_data(as_text=True)

    r_cmp = client.get(f"/api/director/compare?a={ra['id']}&b={rb['id']}")
    assert r_cmp.status_code == 200 and r_cmp.get_json()["diff"]["is_continuation_pair"] is True

    r_act = client.get("/api/activity")
    assert r_act.status_code == 200 and r_act.get_json()["count"] >= 2

    r_bm = client.post("/api/bookmarks", json={"toggle": True, "kind": "cipher", "item_key": "ascon-aead128", "title": "Ascon-AEAD128", "url": "/ciphers/ascon-aead128"})
    assert r_bm.status_code == 200 and r_bm.get_json()["starred"] is False

    assert client.get("/api/literature/inbox/triage").status_code == 200

    # CLI `inbox triage` & MCP Server 56 native tools (`symagent_inbox_triage`)
    parser = cli.build_parser()
    assert "inbox" in parser._subparsers._group_actions[0].choices

    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) == 56
    assert "symagent_inbox_triage" in mcp_names

    tri_call = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_inbox_triage", "arguments": {"action": "triage"}},
        },
        db_path=db_path,
    )
    assert tri_call["result"]["isError"] is False
    tri_data = json.loads(tri_call["result"]["content"][0]["text"])
    assert tri_data["ok"] is True and "counts" in tri_data
