"""Wave-35 Tests: Per-Cipher Attack Progression SVG Timeline, Exportable Scorecard
Markdown & Overleaf LaTeX Table (`/api/scorecard/export.{md,tex}`), Upgraded Global
`⌘K` Quick Jump (Projects + Lit Review), CLI Parity (`gaps`, `budget`, `doctor --check-cache`),
Agent Tool #92 (`get_budget_and_scorecard`), and MCP Tool #60 (`symagent_budget_and_scorecard`).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from symagent import cli, kb, mcp_server, projects, scorecard
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_wave35_timeline_scorecard_export_quickjump_and_mcp60(tmp_path: Path):
    db_path = tmp_path / "wave35.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        # 1. Scorecard LaTeX table exporter
        sc = scorecard.build(conn, include_graph=False)
        tex = scorecard.to_latex_table(sc)
        assert "\\begin{table}" in tex and "\\toprule" in tex and "100.00" in tex

        # Seed a project to verify ⌘K quick-jump finds it
        projects.create_project(conn, "Ascon-AEAD Wave35 Study", target_ciphers="ascon")

        # 2. Agent Tool #92
        assert len(tools_lib.TOOL_SCHEMAS) >= 92
        ctx = tools_lib.ToolContext(conn=conn, workspace=tmp_path)
        ag_res = tools_lib.execute_tool("get_budget_and_scorecard", {"researchers": 5, "include_latex": True}, ctx)
        assert ag_res["ok"] is True
        assert ag_res["result"]["scores"]["sub_scores"]["kb"] == 100.0
        assert "\\begin{tabular}" in ag_res["result"]["latex_table"]
    finally:
        conn.close()

    # 3. Web routes: timeline on /ciphers/aes, /api/scorecard/export.{md,tex}, /api/quick-jump
    client = create_app(db_path=db_path).test_client()
    r_aes = client.get("/ciphers/aes")
    assert r_aes.status_code == 200
    assert "cipher-attack-timeline" in r_aes.get_data(as_text=True)

    r_md = client.get("/api/scorecard/export.md")
    assert r_md.status_code == 200 and "SymAgent 研究就绪度评分卡" in r_md.get_data(as_text=True)

    r_tex = client.get("/api/scorecard/export.tex")
    assert r_tex.status_code == 200 and "\\begin{table}" in r_tex.get_data(as_text=True)

    r_qj = client.get("/api/quick-jump?q=Wave35")
    assert r_qj.status_code == 200
    qj_items = r_qj.get_json()["items"]
    assert any(it["kind"] == "project" and "Wave35" in it["title"] for it in qj_items)

    # 4. MCP Server >= 60 native tools (`symagent_budget_and_scorecard`)
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 60 and "symagent_budget_and_scorecard" in mcp_names

    mcp_call = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_budget_and_scorecard", "arguments": {"researchers": 5}},
        },
        db_path=db_path,
    )
    assert mcp_call["result"]["isError"] is False
    payload = json.loads(mcp_call["result"]["content"][0]["text"])
    assert payload["ok"] is True and payload["scores"]["sub_scores"]["kb"] == 100.0
    assert "\\begin{table}" in payload["latex_table"]


def test_wave35_cli_gaps_budget_and_doctor_check_cache(capsys):
    assert cli.main(["gap-hunter", "--limit", "5", "--json"]) == 0
    g_out = json.loads(capsys.readouterr().out)
    assert g_out["ok"] is True and g_out["kb_readiness_score"] == 100.0

    assert cli.main(["budget", "--researchers", "5", "--json"]) == 0
    b_out = json.loads(capsys.readouterr().out)
    assert b_out["ok"] is True and b_out["preflight_estimate"]["researchers"] == 5

    assert cli.main(["budget", "--researchers", "5"]) == 0
    assert "SymAgent DeepSeek" in capsys.readouterr().out

    assert cli.main(["doctor", "--check-cache", "--json"]) == 0
    d_out = json.loads(capsys.readouterr().out)
    assert d_out["explorer_cache"]["ok"] is True and d_out["explorer_cache"]["ready_count"] >= 11
