"""Wave-31 Tests: Persistent Research Projects Hub (`projects.py`), 5-Stage Readiness Checklist,
Complete SHA-256-Verified Project Bundle ZIP Export (Notes + Related Work LaTeX/BibTeX + Director Overleaf/reproduce.py),
Web `/projects` & `/projects/<id>`, CLI `symagent project`, Agent Tool #90, and MCP Tool #58.
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import zipfile
from pathlib import Path

from symagent import cli, director, kb, mcp_server, projects
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_wave31_research_projects_hub_bundle_web_cli_agent_and_mcp(tmp_path: Path):
    db_path = tmp_path / "wave31.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        # 1. Create a persistent research project & run a local Director study to attach
        created = projects.create_project(
            conn,
            "Ascon-AEAD128 与 Ascon-80pq 安全边界研究",
            description="系统对比 NIST SP 800-232 Ascon-AEAD128 与 160-bit 密钥 Ascon-80pq",
            target_ciphers="ascon-aead128,ascon-80pq",
            notes_md="## 阶段结论\n- 已确认 7/12 轮立方边界。\n",
        )
        assert created["ok"] is True
        pid = created["project"]["id"]
        assert created["project"]["readiness"]["readiness_pct"] == 40.0  # ciphers + notes

        run = director.run_autonomous_research(
            conn,
            "研究 Ascon-AEAD128 差分-线性安全边界",
            mode="local",
            online_prior_art=False,
            parallel=True,
            workspace=tmp_path / "ws_proj",
        )
        assert run["ok"] is True

        att1 = projects.attach_item(conn, pid, kind="director_run", item_ref=str(run["id"]))
        att2 = projects.attach_item(conn, pid, kind="watchlist", item_ref="1", title="Ascon-AEAD128 防撞车监控")
        assert att1["ok"] is True and att2["ok"] is True
        assert att2["project"]["readiness"]["readiness_pct"] == 100.0

        # 2. Export complete SHA-256-verified ZIP bundle
        zip_bytes = projects.export_project_bundle_zip(conn, pid, paper_style="zh_thesis")
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            assert "PROJECT_README.md" in names
            assert "MANIFEST_SHA256.json" in names
            assert "related_work/related_work.tex" in names
            assert "related_work/related_work.bib" in names
            assert f"director_run_{run['id']}/reproduce.py" in names
            assert f"director_run_{run['id']}/overleaf/main.tex" in names
            assert f"director_run_{run['id']}/overleaf/references.bib" in names

            manifest = json.loads(zf.read("MANIFEST_SHA256.json").decode("utf-8"))
            for fname, info in manifest["files"].items():
                assert hashlib.sha256(zf.read(fname)).hexdigest() == info["sha256"]

        # 3. Agent Tool #90
        assert len(tools_lib.TOOL_SCHEMAS) >= 90
        ctx = tools_lib.ToolContext(conn=conn, workspace=tmp_path)
        ag_res = tools_lib.execute_tool("manage_research_project", {"action": "list"}, ctx)
        assert ag_res["ok"] is True and len(ag_res["result"]["projects"]) == 1
    finally:
        conn.close()

    # 4. Web UI & REST APIs
    client = create_app(db_path=db_path).test_client()
    r_list = client.get("/projects")
    assert r_list.status_code == 200 and "Ascon-AEAD128" in r_list.get_data(as_text=True)

    r_det = client.get(f"/projects/{pid}")
    assert r_det.status_code == 200 and "5 阶段科研就绪清单" in r_det.get_data(as_text=True)

    r_patch = client.patch(f"/api/projects/{pid}", json={"status": "drafting", "notes_md": "## 更新笔记\n已开始撰写初稿"})
    assert r_patch.status_code == 200 and r_patch.get_json()["project"]["status"] == "drafting"

    r_zip = client.get(f"/api/projects/{pid}/bundle.zip")
    assert r_zip.status_code == 200 and r_zip.mimetype == "application/zip" and len(r_zip.data) > 1000

    # 5. CLI & MCP Tool #58
    parser = cli.build_parser()
    assert "project" in parser._subparsers._group_actions[0].choices

    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 58 and "symagent_project_workspace" in mcp_names

    mcp_call = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_project_workspace", "arguments": {"action": "get", "project_id": pid}},
        },
        db_path=db_path,
    )
    assert mcp_call["result"]["isError"] is False
    mcp_data = json.loads(mcp_call["result"]["content"][0]["text"])
    assert mcp_data["ok"] is True and mcp_data["project"]["status"] == "drafting"
