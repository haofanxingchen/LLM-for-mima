"""Wave-30 Tests: Automated Multi-Paper Literature Review & Comparative LaTeX Matrix Engine
(`lit_review.py`), Web `/lit-review` + `/api/lit-review` + `.bib`/`.md` exports,
CLI `symagent lit-review`, Agent Tool #89 (`generate_literature_review`), and MCP Tool #57 (`symagent_lit_review`).
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from symagent import cli, kb, lit_review, mcp_server
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_wave30_lit_review_engine_web_cli_agent_and_mcp(tmp_path: Path):
    db_path = tmp_path / "wave30.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        # 1. Core multi-cipher review generation + strict 1-to-1 BibTeX grounding
        res = lit_review.generate_literature_review(
            conn,
            ciphers="ascon,ascon-aead128,ascon-80pq",
            limit_papers=30,
        )
        assert res["ok"] is True
        assert res["summary"]["ciphers_count"] == 3
        assert res["summary"]["attacks_count"] >= 5
        assert res["summary"]["papers_count"] >= 5
        assert "\\begin{table}" in res["latex_table"] and "\\toprule" in res["latex_table"]
        assert len(res["unexplored_gaps"]) == 3

        # Every \cite{key} emitted in latex_section MUST exist in the generated BibTeX (zero hallucination!)
        cited_keys = set()
        for grp in re.findall(r"\\cite\{([^}]+)\}", res["latex_section"]):
            for k in grp.split(","):
                if k.strip():
                    cited_keys.add(k.strip())
        bib_keys = set(res["bib_keys"])
        assert cited_keys, "Expected grounded \\cite{...} keys in generated LaTeX"
        assert cited_keys.issubset(bib_keys), f"Hallucinated cite keys: {cited_keys - bib_keys}"

        # Free-text query inference test
        q_res = lit_review.generate_literature_review(conn, query_text="ChaCha20 differential-linear", limit_papers=20)
        assert q_res["ok"] is True and q_res["summary"]["attacks_count"] >= 3

        # 2. Agent Tool #89 registration & execution (preserving DeepSeek compact routing)
        assert len(tools_lib.TOOL_SCHEMAS) >= 89
        ctx = tools_lib.ToolContext(conn=conn, workspace=tmp_path)
        a_out = tools_lib.execute_tool(
            "generate_literature_review",
            {"ciphers": "chacha20,chacha8", "method": "differential-linear", "limit_papers": 15},
            ctx,
        )
        assert a_out["ok"] is True and a_out["result"]["summary"]["attacks_count"] >= 3
    finally:
        conn.close()

    # 3. Web /lit-review + REST API + .bib & .md downloads
    client = create_app(db_path=db_path).test_client()
    r_page = client.get("/lit-review?ciphers=ascon,ascon-aead128")
    assert r_page.status_code == 200
    html = r_page.get_data(as_text=True)
    assert "自动化多论文相关工作综述" in html and "lr-copy-latex" in html

    r_api = client.post("/api/lit-review", json={"ciphers": "poseidon2,neptune,ciminion", "method": "algebraic"})
    assert r_api.status_code == 200 and r_api.get_json()["summary"]["ciphers_count"] == 3

    r_bib = client.get("/api/lit-review/export.bib?ciphers=ascon")
    assert r_bib.status_code == 200 and "@" in r_bib.get_data(as_text=True)

    r_md = client.get("/api/lit-review/export.md?ciphers=ascon")
    assert r_md.status_code == 200 and "历年 SOTA 攻击对比总表" in r_md.get_data(as_text=True)

    # 4. CLI parser exposes `lit-review`
    parser = cli.build_parser()
    assert "lit-review" in parser._subparsers._group_actions[0].choices

    # 5. MCP Server >= 57 native tools (`symagent_lit_review`)
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 57 and "symagent_lit_review" in mcp_names

    call_resp = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_lit_review", "arguments": {"ciphers": "sm4,sm4-gcm-siv", "limit_papers": 15}},
        },
        db_path=db_path,
    )
    assert call_resp["result"]["isError"] is False
    mcp_data = json.loads(call_resp["result"]["content"][0]["text"])
    assert mcp_data["ok"] is True and mcp_data["summary"]["ciphers_count"] == 2
