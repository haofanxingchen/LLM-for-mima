"""Wave-20 Tests: Autonomous Research Prior-Art Lookup & Feasibility Gate.

Covers:
1. Core prior-art & value-assessment engine across 4 real cryptanalytic scenarios:
   - Deprecated / practically broken primitive (MD5 / DES / AES-FF3-1) -> STOP_ALREADY_BROKEN;
   - Low-round already-covered target (PRESENT 5r differential vs 28r frontier) -> BASELINE_ONLY / PIVOT_RECOMMENDED with concrete pivots;
   - High-value unexplored method gap on modern frontier cipher (e.g. HCTR2 / Ascon-AEAD128 committing or differential-linear) -> GO_HIGH_VALUE / GO_INCREMENTAL;
   - Mocked live online sources (ePrint/OpenAlex/arXiv) extracting claimed rounds, local KB deduplication, offline graceful fallback, and auto_ingest_drafts to isolated temp inbox.
2. Agent tools (85 tools total), DeepSeek compact routing (<= 35 tools), and role allowlists (scout/theorist/critic).
3. Copilot prior_art_gate intent + autonomous local execution & Markdown verdict rendering.
4. Long-Horizon Mission Iteration #1 automatic prior_art_gate strategy.
5. Web /research-gate, POST /api/research-gate/assess, GET /api/research-gate/history, /api/quick-jump, and MCP Server 2.6 (49 tools).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

from symagent import copilot, kb, long_horizon, mcp_server, prior_art, roles
from symagent.agent import loop as loop_lib
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def seeded_db_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("wave20_base") / "template.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, base)
        init_db(base).close()
    else:
        conn = init_db(base)
        kb.ingest_all(conn)
        conn.close()
    return base


def _seeded_db(tmp_path: Path, template_db: Path):
    db_path = tmp_path / "wave20.sqlite3"
    shutil.copy2(template_db, db_path)
    conn = init_db(db_path)
    return db_path, conn


def test_prior_art_verdicts_across_broken_baseline_and_gap(tmp_path: Path, seeded_db_template: Path):
    _, conn = _seeded_db(tmp_path, seeded_db_template)
    try:
        before_hist = len(prior_art.list_recent_checks(conn, limit=100))
        # 1. Deprecated / full-round broken primitive -> STOP_ALREADY_BROKEN
        rep_md5 = prior_art.assess_research_value(
            conn,
            "尝试对 MD5 做新的碰撞攻击立项，看看值不值得做",
            online=False,
        )
        assert rep_md5["ok"] is True
        assert rep_md5["target"]["cipher_slug"] == "md5"
        assert rep_md5["verdict"] == "STOP_ALREADY_BROKEN"
        assert rep_md5["local_kb"]["is_deprecated"] is True
        assert len(rep_md5["pivot_suggestions"]) >= 1
        assert rep_md5["check_id"] >= 1

        # 2. Low-round target far below known frontier -> BASELINE_ONLY / PIVOT_RECOMMENDED
        rep_pres = prior_art.assess_research_value(
            conn,
            "我想对 PRESENT-80 做 5 轮差分特征搜索，看看有没有人做过、值不值得当新攻击做",
            online=False,
        )
        assert rep_pres["target"]["cipher_slug"] == "present"
        assert rep_pres["target"]["method"] == "differential"
        assert rep_pres["target"]["target_rounds"] == 5
        assert rep_pres["verdict"] in ("BASELINE_ONLY", "PIVOT_RECOMMENDED")
        assert rep_pres["scores"]["originality_headroom"] < 40.0
        assert len(rep_pres["pivot_suggestions"]) >= 1

        # 3. Unexplored method gap on modern 2025-2026 frontier cipher (HCTR2 / Ascon-AEAD128)
        rep_gap = prior_art.assess_research_value(
            conn,
            "评估对 HCTR2 开展 boomerang 回旋镖分析有没有人做过、值不值得立项",
            online=False,
        )
        assert rep_gap["target"]["cipher_slug"] == "hctr2"
        assert rep_gap["target"]["method"] == "boomerang"
        assert rep_gap["verdict"] in ("GO_HIGH_VALUE", "GO_INCREMENTAL")
        assert rep_gap["scores"]["method_gap"] >= 85.0
        assert rep_gap["overall_score"] >= 65.0

        # Markdown rendering & history persistence
        md = prior_art.render_markdown(rep_gap)
        assert "自主文献查重与研究价值评估" in md
        assert rep_gap["verdict"] in md
        hist = prior_art.list_recent_checks(conn, limit=100)
        assert len(hist) == before_hist + 3
        fetched = prior_art.get_check(conn, rep_gap["check_id"])
        assert fetched is not None and fetched["report"]["verdict"] == rep_gap["verdict"]
    finally:
        conn.close()


def test_online_mocked_sources_round_extraction_offline_fallback_and_draft_capture(tmp_path: Path, seeded_db_template: Path):
    _, conn = _seeded_db(tmp_path, seeded_db_template)
    try:
        # Mocked online sources: 3 succeed (1 returns an 8-round new paper not in KB), 1 fails gracefully
        def _fake_eprint(query: str, limit: int = 5, since: str = "2018-01-01") -> List[Dict[str, Any]]:
            return [
                {
                    "title": "New 8-Round Differential-Linear Cryptanalysis of Ascon-AEAD128",
                    "authors": "Alice Researcher, Bob Crypt",
                    "year": 2026,
                    "venue": "IACR ePrint 2026/9999",
                    "url": "https://eprint.iacr.org/2026/9999",
                    "abstract": "We present an improved 8-round differential-linear attack on Ascon-AEAD128 cipher.",
                }
            ]

        def _fake_openalex(query: str, limit: int = 5, since: str = "2018-01-01") -> List[Dict[str, Any]]:
            return [
                {
                    "title": "New 8-Round Differential-Linear Cryptanalysis of Ascon-AEAD128",
                    "authors": "Alice Researcher",
                    "year": 2026,
                    "venue": "ToSC",
                    "url": "https://eprint.iacr.org/2026/9999",
                    "abstract": "Duplicate title across sources to verify deduplication.",
                }
            ]

        def _fake_arxiv(query: str, limit: int = 5, since: str = "2018-01-01") -> List[Dict[str, Any]]:
            return [
                {
                    "title": "Automated 7-Round Cube and Integral Cryptanalysis of Ascon",
                    "authors": "Carol Analyst",
                    "year": 2025,
                    "venue": "arXiv",
                    "url": "https://arxiv.org/abs/2512.99999",
                    "abstract": "We study 7-round integral and cube properties of Ascon permutation cipher.",
                }
            ]

        def _fake_broken_source(query: str, limit: int = 5, since: str = "2018-01-01") -> List[Dict[str, Any]]:
            raise ConnectionError("simulated network outage")

        temp_inbox = tmp_path / "inbox_drafts.yaml"
        rep = prior_art.assess_research_value(
            conn,
            "我想对 Ascon 做 6 轮差分-线性分析，查查在线论文有没有人做过",
            cipher="ascon",
            method="differential-linear",
            target_rounds=6,
            online=True,
            sources=[
                ("eprint", _fake_eprint),
                ("openalex", _fake_openalex),
                ("arxiv", _fake_arxiv),
                ("crossref", _fake_broken_source),
            ],
            auto_ingest_drafts=True,
            inbox_path=temp_inbox,
        )
        onl = rep["online_literature"]
        assert onl["online_status"] == "live"
        assert onl["sources_ok"] == 3
        assert onl["hit_count"] == 2  # deduplicated eprint + openalex
        assert onl["max_claimed_rounds"] == 8
        assert onl["new_not_in_kb_count"] == 2
        # Because online already reached 8 rounds while target is 6 rounds, verdict MUST NOT claim high-value new attack!
        assert rep["verdict"] in ("BASELINE_ONLY", "PIVOT_RECOMMENDED")
        assert rep["scores"]["originality_headroom"] < 40.0
        # Draft capture wrote to temp_inbox without mutating real kb/
        assert onl["draft_ingest"]["added_count"] == 2
        assert temp_inbox.is_file()
        saved = yaml.safe_load(temp_inbox.read_text(encoding="utf-8"))
        assert len(saved["papers"]) == 2
        assert all(p["status"] == "draft" for p in saved["papers"])

        # Complete offline failure fallback: never throws, cleanly marks offline_kb_only
        rep_off = prior_art.assess_research_value(
            conn,
            "评估对 Neptune 做代数分析的价值",
            online=True,
            sources=[("eprint", _fake_broken_source), ("openalex", _fake_broken_source)],
        )
        assert rep_off["ok"] is True
        assert rep_off["online_literature"]["online_status"] == "offline_kb_only"
        assert rep_off["online_literature"]["sources_ok"] == 0
    finally:
        conn.close()


def test_agent_tools_85_roles_and_copilot_prior_art_gate(tmp_path: Path, seeded_db_template: Path):
    _, conn = _seeded_db(tmp_path, seeded_db_template)
    try:
        names = {t["function"]["name"] for t in tools_lib.TOOL_SCHEMAS}
        assert len(tools_lib.TOOL_SCHEMAS) >= 85
        assert {"assess_research_value", "search_online_literature"} <= names
        assert "assess_research_value" in loop_lib.SYSTEM_PROMPT

        # Compact DeepSeek routing still stays <= 35 tools on focused solver queries
        routed, _ = tools_lib.route_tool_schemas("分析 PRESENT 的差分和 S 盒", tools_lib.TOOL_SCHEMAS)
        assert len(routed) <= 35
        assert any(t["function"]["name"] == "assess_research_value" for t in routed)

        # Research planning trigger picks up search_online_literature
        routed_pa, _ = tools_lib.route_tool_schemas("查一下 Ascon 差分-线性有没有人做过值不值得立项", tools_lib.TOOL_SCHEMAS)
        pa_names = {t["function"]["name"] for t in routed_pa}
        assert {"assess_research_value", "search_online_literature"} <= pa_names

        # Team roles allowlists
        for rname in ("scout", "theorist", "critic"):
            allowed = roles.allowed_tools(rname)
            assert allowed is not None
            assert "assess_research_value" in allowed
            assert "search_online_literature" in allowed

        # Direct tool execution (offline fast)
        ctx = tools_lib.ToolContext(conn=conn, workspace=tmp_path)
        out = tools_lib.execute_tool(
            "assess_research_value",
            {"goal": "对 PRESENT 做 5 轮差分特征搜索值不值得做", "online": False},
            ctx,
        )
        assert out["ok"] is True
        assert out["result"]["verdict"] in ("BASELINE_ONLY", "PIVOT_RECOMMENDED")

        # Copilot plan & local execution detects prior_art_gate intent
        info, plan = copilot.build_autonomous_plan(conn, "我想对 HCTR2 做密钥承诺分析，先看看有没有人做过、值不值得做")
        assert "prior_art_gate" in info["intents"]
        assert plan[0]["tool"] == "assess_research_value"
    finally:
        conn.close()


def test_long_horizon_mission_runs_prior_art_gate_first(tmp_path: Path, seeded_db_template: Path):
    _, conn = _seeded_db(tmp_path, seeded_db_template)
    try:
        m = long_horizon.create_mission(
            conn,
            goal="探索 HCTR2 差分与模式安全边界",
            cipher_slug="hctr2",
            direction="differential",
            max_iterations=5,
            config={"online_prior_art": False},
        )
        # Iteration 0 automatic prior-art gate runs immediately on mission creation!
        assert m["prior_art_gate"] is not None
        assert m["prior_art_gate"]["verdict"] in (
            "GO_HIGH_VALUE", "GO_INCREMENTAL", "PIVOT_RECOMMENDED", "BASELINE_ONLY", "STOP_ALREADY_BROKEN"
        )
        assert any(a["strategy"] == "prior_art_gate" and a["iteration"] == 0 for a in m["attempts"])

        # Step 1 still executes kat_baseline cleanly without consuming probe budget
        res = long_horizon.step_mission(conn, m["id"])
        assert res["current_iteration"] == 1
        assert any(a["strategy"] == "kat_baseline" and a["iteration"] == 1 for a in res["attempts"])
    finally:
        conn.close()


def test_web_research_gate_and_mcp_49_tools(tmp_path: Path, seeded_db_template: Path):
    db_path, conn = _seeded_db(tmp_path, seeded_db_template)
    conn.close()

    # Web UI & APIs
    app = create_app(db_path=db_path)
    client = app.test_client()

    r_page = client.get("/research-gate")
    assert r_page.status_code == 200
    assert "研究立项自主查重与科研价值雷达" in r_page.get_data(as_text=True)

    r_api = client.post(
        "/api/research-gate/assess",
        json={
            "goal": "对 DES 做新的差分攻击有没有意义",
            "cipher": "des",
            "method": "differential",
            "online": False,
        },
    )
    assert r_api.status_code == 200
    payload = r_api.get_json()
    assert payload["ok"] is True
    assert payload["verdict"] == "STOP_ALREADY_BROKEN"
    assert "自主文献查重与研究价值评估" in payload["markdown"]

    r_hist = client.get("/api/research-gate/history")
    assert r_hist.status_code == 200
    hist = r_hist.get_json()
    assert hist["ok"] is True and len(hist["items"]) >= 1

    r_qj = client.get("/api/quick-jump?q=查重")
    assert r_qj.status_code == 200
    assert any(it["url"] == "/research-gate" for it in r_qj.get_json()["items"])

    # MCP Server 2.6 (49 tools)
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 49
    assert {"symagent_assess_research_value", "symagent_search_online_literature"} <= mcp_names

    call_resp = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "symagent_assess_research_value",
                "arguments": {"goal": "对 Neptune 做 CICO 代数分析值不值得做", "online": False},
            },
        },
        db_path=db_path,
    )
    assert call_resp["result"]["isError"] is False
    mcp_data = json.loads(call_resp["result"]["content"][0]["text"])
    assert mcp_data["ok"] is True
    assert mcp_data["target"]["cipher_slug"] == "neptune"
