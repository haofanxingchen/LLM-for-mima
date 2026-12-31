"""Wave-21 Tests: AI Chief Research Director — Autonomous Researcher Spawning,
Task Allocation, Mid-Flight Review, Dynamic Specialist Spawning & Executive Synthesis.

Covers:
1. Domain-adaptive researcher spawning across 3 distinct topics with ONLY a single topic input:
   - ZK/AO topic (Poseidon2) -> spawns ZK prime-field researcher + sponge researcher + clean-room verifier;
   - Custom cipher design topic (ARX) -> spawns custom cipher architect + 4-arch auditor + benchmark experimenter + clean-room verifier;
   - Already-covered / low-round topic (PRESENT 5r differential) -> Phase 0 prior-art gate triggers
     Director mid-flight SPAWN_SPECIALIST to recruit a Frontier Pivot Specialist dynamically!
2. Persistence in SQLite `director_runs`, `list_director_runs`, `get_director_run`, and live event stream callback.
3. Agent tool #86 (`run_autonomous_research_team`), DeepSeek routing (<=35 tools on focused solver queries),
   and Copilot `autonomous_director` intent routing.
4. Web `/director`, `POST /api/director/run`, `POST /api/director/stream` (SSE), `GET /api/director/runs`,
   `/team` upgrade banner, `/api/quick-jump` search, CLI `research` / `director` subcommand, and MCP Server 2.7 (50 tools).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from symagent import cli, copilot, director, kb, mcp_server
from symagent.agent import loop as loop_lib
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def seeded_db_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("wave21_base") / "template.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, base)
        init_db(base).close()
    else:
        conn = init_db(base)
        kb.ingest_all(conn)
        conn.close()
    return base


def _clone_db(tmp_path: Path, template_db: Path):
    db_path = tmp_path / "wave21.sqlite3"
    shutil.copy2(template_db, db_path)
    conn = init_db(db_path)
    return db_path, conn


def test_director_spawns_domain_tailored_zk_team_and_persists(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        events = []
        res = director.run_autonomous_research(
            conn,
            "研究 Poseidon2 零知识哈希的素域 CICO 代数求根与海绵域分离安全性",
            mode="local",
            online_prior_art=False,
            workspace=tmp_path / "ws_zk",
            on_event=events.append,
        )
        assert res["ok"] is True
        assert res["status"] == "completed"
        assert res["verified"] is True
        assert len(res["roster"]) >= 4
        # Domain-adaptive researchers (NOT generic hardcoded names!)
        names_joined = " ".join(r["name"] for r in res["roster"])
        assert "零知识" in names_joined or "素域" in names_joined
        # Mandatory clean-room independent verifier governance
        assert any(r["isolation"] == "clean_room" for r in res["roster"])
        # Director review decisions recorded
        assert len(res["decisions"]) == len(res["roster"])
        assert "AI 首席研究员自主统筹研究报告" in res["final_report_md"]
        # Event timeline integrity
        ev_types = [e["type"] for e in events]
        for required in ("director_started", "prior_art_checked", "team_spawned", "researcher_assigned", "researcher_completed", "director_review", "director_completed"):
            assert required in ev_types

        # Persistence check
        runs = director.list_director_runs(conn, limit=10)
        assert len(runs) >= 1 and runs[0]["id"] == res["id"]
        fetched = director.get_director_run(conn, res["id"])
        assert fetched is not None and len(fetched["roster"]) == len(res["roster"])
    finally:
        conn.close()


def test_director_dynamically_spawns_pivot_specialist_on_low_round_topic(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        events = []
        res = director.run_autonomous_research(
            conn,
            "我想对 PRESENT-80 做 5 轮差分特征搜索，看看值不值得当新攻击发表",
            mode="local",
            online_prior_art=False,
            workspace=tmp_path / "ws_pivot",
            on_event=events.append,
        )
        assert res["ok"] is True
        # Phase 0 catches low-round overlap -> Director dynamically spawns a Pivot Specialist mid-flight!
        assert res["prior_art_gate"]["verdict"] in ("BASELINE_ONLY", "PIVOT_RECOMMENDED")
        spawned = [r for r in res["roster"] if r.get("dynamically_spawned")]
        assert len(spawned) >= 1
        assert any(d["decision"] == "SPAWN_SPECIALIST" for d in res["decisions"])
        assert any(e["type"] == "specialist_spawned" for e in events)
        # Key-recovery researcher also generated inline SVG/TikZ diagram
        assert len(res["diagrams"]) >= 1
        assert res["diagrams"][0]["svg"].startswith("<svg")
    finally:
        conn.close()


def test_director_custom_cipher_design_team(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        res = director.run_autonomous_research(
            conn,
            "设计并体检一个轻量化 64-bit ARX 自定义密码方案并与 PRESENT 对标",
            mode="local",
            online_prior_art=False,
            workspace=tmp_path / "ws_design",
        )
        assert res["ok"] is True
        assert res["status"] == "completed"
        assert any("设计" in r["name"] or "构筑" in r["name"] for r in res["roster"])
        assert any(r["isolation"] == "clean_room" for r in res["roster"])
    finally:
        conn.close()


def test_agent_86_tools_copilot_and_cli_research_subcommand(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        names = {t["function"]["name"] for t in tools_lib.TOOL_SCHEMAS}
        assert len(tools_lib.TOOL_SCHEMAS) >= 86
        assert "run_autonomous_research_team" in names
        assert "Agent 工具" in loop_lib.SYSTEM_PROMPT and "run_autonomous_research_team" in loop_lib.SYSTEM_PROMPT

        # DeepSeek focused solver routing stays compact (<= 35)
        routed_solver, _ = tools_lib.route_tool_schemas("分析 PRESENT 的差分和 S 盒", tools_lib.TOOL_SCHEMAS)
        assert len(routed_solver) <= 35

        # Team/Director prompt routes run_autonomous_research_team
        routed_dir, _ = tools_lib.route_tool_schemas("由 AI 组建团队分配任务统筹研究 Ascon", tools_lib.TOOL_SCHEMAS)
        assert any(t["function"]["name"] == "run_autonomous_research_team" for t in routed_dir)

        # Copilot recognizes autonomous_director intent
        info, plan = copilot.build_autonomous_plan(conn, "请组建团队产生研究员并分配任务统筹研究 Poseidon2")
        assert "autonomous_director" in info["intents"]
        assert len(plan) == 1 and plan[0]["tool"] == "run_autonomous_research_team"

        # CLI parser exposes `director` and alias `auto-team`
        parser = cli.build_parser()
        choices = parser._subparsers._group_actions[0].choices
        assert "director" in choices and "auto-team" in choices
    finally:
        conn.close()


def test_web_director_ui_sse_and_mcp_50_tools(tmp_path: Path, seeded_db_template: Path):
    db_path, conn = _clone_db(tmp_path, seeded_db_template)
    conn.close()

    app = create_app(db_path=db_path)
    client = app.test_client()

    # Web /director & /team upgrade banner
    r_dir = client.get("/director")
    assert r_dir.status_code == 200
    assert "AI 首席研究员" in r_dir.get_data(as_text=True)

    r_team = client.get("/team")
    assert r_team.status_code == 200
    assert "/director" in r_team.get_data(as_text=True)

    r_qj = client.get("/api/quick-jump?q=首席研究员")
    assert r_qj.status_code == 200
    assert any(it["url"] == "/director" for it in r_qj.get_json()["items"])

    # SSE stream endpoint
    r_sse = client.post(
        "/api/director/stream",
        json={"topic": "研究 Poseidon2 零知识哈希 CICO 代数安全性", "mode": "local", "online_prior_art": False},
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.content_type
    raw = r_sse.get_data(as_text=True)
    frames = [json.loads(ln[5:].strip()) for ln in raw.splitlines() if ln.startswith("data:")]
    ftypes = [f.get("type") for f in frames]
    assert "team_spawned" in ftypes and "director_completed" in ftypes

    # History & detail endpoints
    r_runs = client.get("/api/director/runs")
    assert r_runs.status_code == 200
    items = r_runs.get_json()["items"]
    assert len(items) >= 1
    r_det = client.get(f"/api/director/runs/{items[0]['id']}")
    assert r_det.status_code == 200
    assert r_det.get_json()["status"] == "completed"

    # MCP Server 2.7 (50 tools)
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 50
    assert "symagent_run_autonomous_research_team" in mcp_names

    call_resp = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "symagent_run_autonomous_research_team",
                "arguments": {"topic": "研究 Poseidon2 CICO 代数安全性", "mode": "local", "online_prior_art": False},
            },
        },
        db_path=db_path,
    )
    assert call_resp["result"]["isError"] is False
    mcp_data = json.loads(call_resp["result"]["content"][0]["text"])
    assert mcp_data["ok"] is True and len(mcp_data["roster"]) >= 4
