"""Wave-23 Tests: Automated LaTeX Paper Drafter (Overleaf ZIP), Standalone Offline `reproduce.py`,
Unattended `autopipeline`, Deduplicated Watchlist & OS Scheduler, Cross-Page Web UX,
Agent Tool #88, and MCP Server 2.9 (54 tools).
"""

from __future__ import annotations

import io
import json
import re
import shutil
import zipfile
from pathlib import Path

import pytest

from symagent import autopipeline, cli, director, kb, mcp_server, paper_drafter, watchlist
from symagent.agent import loop as loop_lib
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def seeded_db_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("wave23_base") / "template.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, base)
        init_db(base).close()
    else:
        conn = init_db(base)
        kb.ingest_all(conn)
        conn.close()
    return base


def _clone_db(tmp_path: Path, template_db: Path):
    db_path = tmp_path / "wave23.sqlite3"
    shutil.copy2(template_db, db_path)
    conn = init_db(db_path)
    return db_path, conn


def test_paper_drafter_three_styles_grounded_citations_repro_and_overleaf_zip(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        run = director.run_autonomous_research(
            conn,
            "研究 PRESENT-80 密钥恢复与差分安全边界",
            mode="local",
            online_prior_art=False,
            parallel=True,
            workspace=tmp_path / "ws_paper",
        )
        assert run["ok"] is True and run["status"] == "completed"

        for style, expected_docclass in (
            ("zh_thesis", r"\documentclass[12pt,a4paper]{ctexart}"),
            ("iacr_lncs", r"\documentclass[11pt,a4paper]{article}"),
            ("ieee_trans", r"\documentclass[journal]{IEEEtran}"),
        ):
            draft = paper_drafter.draft_paper_from_director_run(conn, run["id"], style=style)
            assert draft["ok"] is True
            assert expected_docclass in draft["tex"]
            assert r"\begin{abstract}" in draft["tex"]
            assert r"\begin{table}" in draft["tex"]
            assert r"\bibliography{references}" in draft["tex"]
            assert draft["verified_citations_count"] >= 1
            assert draft["figures_count"] >= 1

            # Zero-hallucination citation check: EVERY \cite{k1,k2} key MUST appear in references.bib
            bib_keys = set(re.findall(r"@\w+\{([^,\s]+),", draft["bib"]))
            cited_keys = set()
            for grp in re.findall(r"\\cite\{([^}]+)\}", draft["tex"]):
                for k in grp.split(","):
                    if k.strip():
                        cited_keys.add(k.strip())
            assert cited_keys and cited_keys.issubset(bib_keys)

            # Valid Python reproducibility script
            compile(draft["reproduce_script"], f"reproduce_{style}.py", "exec")
            assert "RECORDED_CALLS" in draft["reproduce_script"]

        # Overleaf ZIP package
        ol_bytes, ol_meta = paper_drafter.build_overleaf_zip(conn, run["id"], style="zh_thesis")
        assert ol_meta["ok"] is True and ol_meta["files_count"] >= 6
        with zipfile.ZipFile(io.BytesIO(ol_bytes), "r") as zf:
            ol_names = set(zf.namelist())
            for req in ("main.tex", "references.bib", "reproduce.py", "README_OVERLEAF.txt", "MANIFEST.md"):
                assert req in ol_names
            assert any(n.startswith("figures/") and n.endswith(".tex") for n in ol_names)
            assert any(n.startswith("figures/") and n.endswith(".svg") for n in ol_names)

        # Director bundle ZIP now also embeds reproduce.py + paper/main.tex + paper/references.bib
        b_bytes, _ = director.export_director_bundle_zip(conn, run["id"])
        with zipfile.ZipFile(io.BytesIO(b_bytes), "r") as zf:
            b_names = set(zf.namelist())
            assert "reproduce.py" in b_names
            assert "paper/main.tex" in b_names
            assert "paper/references.bib" in b_names
    finally:
        conn.close()


def test_watchlist_deduplication_and_os_schedule_instructions(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        w1 = watchlist.add_watch(conn, "Ascon-AEAD128 differential-linear")
        assert w1["already_existed"] is False
        w2 = watchlist.add_watch(conn, "  ascon-aead128 differential-linear  ")
        assert w2["already_existed"] is True and w2["id"] == w1["id"]
        assert len(watchlist.list_watches(conn)) == 1

        sched = watchlist.schedule_instructions(hour=9, minute=15, auto_ingest_drafts=True)
        assert sched["ok"] is True and sched["time"] == "09:15"
        assert "schtasks /Create" in sched["windows_schtasks"] and "09:15" in sched["windows_schtasks"]
        assert "15 9 * * *" in sched["linux_macos_crontab"]
    finally:
        conn.close()


def test_unattended_autopipeline_end_to_end(tmp_path: Path, seeded_db_template: Path):
    _, conn = _clone_db(tmp_path, seeded_db_template)
    try:
        out_dir = tmp_path / "auto_out"
        res = autopipeline.run_autopipeline(
            conn,
            topics=["研究 Poseidon2 零知识哈希的 CICO 代数安全边界"],
            mode="local",
            online_prior_art=False,
            paper_style="iacr_lncs",
            register_watchlist=True,
            out_dir=out_dir,
        )
        assert res["ok"] is True
        assert res["topics_count"] == 1 and res["completed_count"] == 1
        assert Path(res["summary_path"]).is_file()
        item = res["items"][0]
        assert Path(item["bundle_zip"]).is_file()
        assert Path(item["overleaf_zip"]).is_file()
        assert item["watch_id"] is not None
        assert len(watchlist.list_watches(conn)) == 1
    finally:
        conn.close()


def test_web_overleaf_repro_cross_page_cli_agent_88_and_mcp_54(tmp_path: Path, seeded_db_template: Path):
    db_path, conn = _clone_db(tmp_path, seeded_db_template)
    conn.close()

    app = create_app(db_path=db_path)
    client = app.test_client()

    # Cross-page links on /ciphers/<slug>, /copilot, /director, /settings, /api/quick-jump
    r_c = client.get("/ciphers/present")
    assert r_c.status_code == 200
    c_html = r_c.get_data(as_text=True)
    assert "/director" in c_html and "/research-gate" in c_html and "watch-cipher-btn" in c_html

    r_cop = client.get("/copilot")
    assert r_cop.status_code == 200 and "btn-escalate-director" in r_cop.get_data(as_text=True)

    r_dir = client.get("/director")
    assert r_dir.status_code == 200 and "dir-dl-overleaf" in r_dir.get_data(as_text=True) and "dir-dl-repro" in r_dir.get_data(as_text=True)

    r_set = client.get("/settings")
    assert r_set.status_code == 200 and "工具动态意图路由" in r_set.get_data(as_text=True)

    r_qj = client.get("/api/quick-jump?q=ascon")
    assert r_qj.status_code == 200
    qj_kinds = {it["kind"] for it in r_qj.get_json()["items"]}
    assert "director" in qj_kinds and "research_gate" in qj_kinds

    # Director paper.tex, overleaf.zip, reproduce.py APIs
    r_run = client.post(
        "/api/director/run",
        json={"topic": "研究 Poseidon2 CICO 代数安全性", "mode": "local", "online_prior_art": False},
    )
    assert r_run.status_code == 200
    rid = r_run.get_json()["id"]

    r_tex = client.get(f"/api/director/runs/{rid}/paper.tex?style=iacr_lncs")
    assert r_tex.status_code == 200 and r"\begin{abstract}" in r_tex.get_data(as_text=True)

    r_ol = client.get(f"/api/director/runs/{rid}/overleaf.zip?style=zh_thesis")
    assert r_ol.status_code == 200 and r_ol.content_type == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r_ol.data), "r") as zf:
        assert "main.tex" in zf.namelist() and "references.bib" in zf.namelist() and "reproduce.py" in zf.namelist()

    r_rep = client.get(f"/api/director/runs/{rid}/reproduce.py")
    assert r_rep.status_code == 200
    compile(r_rep.get_data(as_text=True), "reproduce_api.py", "exec")

    # CLI subcommands
    parser = cli.build_parser()
    choices = parser._subparsers._group_actions[0].choices
    for cmd_name in ("draft-paper", "autopipeline", "watch"):
        assert cmd_name in choices

    # Agent 88 tools + DeepSeek compact routing <= 35
    tool_names = {t["function"]["name"] for t in tools_lib.TOOL_SCHEMAS}
    assert len(tools_lib.TOOL_SCHEMAS) >= 88
    assert "draft_research_paper" in tool_names
    assert "Agent 工具" in loop_lib.SYSTEM_PROMPT and "draft_research_paper" in loop_lib.SYSTEM_PROMPT
    routed_solver, _ = tools_lib.route_tool_schemas("分析 PRESENT 的差分和 S 盒", tools_lib.TOOL_SCHEMAS)
    assert len(routed_solver) <= 35

    # MCP Server >= 54 native tools
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 54
    assert "symagent_draft_research_paper" in mcp_names
    assert "symagent_autopipeline" in mcp_names

    draft_call = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_draft_research_paper", "arguments": {"run_id": rid, "style": "zh_thesis"}},
        },
        db_path=db_path,
    )
    assert draft_call["result"]["isError"] is False
    draft_data = json.loads(draft_call["result"]["content"][0]["text"])
    assert draft_data["ok"] is True and r"\begin{document}" in draft_data["tex"]
