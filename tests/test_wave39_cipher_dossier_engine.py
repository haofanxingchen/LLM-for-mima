"""Wave-39 Tests: One-Click Automated Cipher Security Dossier Engine (`src/symagent/dossier.py`),
Web `/ciphers/<slug>/dossier`, REST `.json`/`.md`/`.tex`, CLI `symagent dossier`,
Agent Tool #93 (`generate_cipher_dossier`), and MCP Tool #61 (`symagent_cipher_dossier`).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from symagent import cli, dossier, kb, mcp_server
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_wave39_cipher_dossier_engine_web_agent93_and_mcp61(tmp_path: Path):
    db_path = tmp_path / "wave39.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        # 1. SPN cipher dossier (runs KAT + SPN CP-SAT + CipherDAG + Key-Recovery + Quantum + LitReview!)
        d_pres = dossier.generate_cipher_dossier(conn, "present", run_solvers=True)
        assert d_pres["ok"] is True
        assert d_pres["kat_verification"]["ok"] is True
        assert "spn_cpsat_and_sbox" in d_pres["solver_audit"]["engines_executed"]
        assert "cipher_dag_ir" in d_pres["solver_audit"]["engines_executed"]
        assert "key_recovery_stitcher" in d_pres["solver_audit"]["engines_executed"]
        assert "quantum_grover_maxdepth" in d_pres["solver_audit"]["engines_executed"]
        assert "\\section{Security Dossier:" in d_pres["latex"]
        assert "@" in d_pres["bibtex"]

        # 2. 8-bit S-box + new Wave-38 cipher dossier (`aes` and `scarf`)
        d_aes = dossier.generate_cipher_dossier(conn, "aes", run_solvers=True)
        assert d_aes["ok"] is True and d_aes["kat_verification"]["ok"] is True
        assert "sbox_8bit_fwht_anf" in d_aes["solver_audit"]["engines_executed"]

        d_scarf = dossier.generate_cipher_dossier(conn, "scarf", run_solvers=False)
        assert d_scarf["ok"] is True and d_scarf["kat_verification"]["ok"] is True
        assert len(d_scarf["standards"]) >= 1

        # 3. Agent Tool #93
        assert len(tools_lib.TOOL_SCHEMAS) >= 93
        ctx = tools_lib.ToolContext(conn=conn, workspace=tmp_path)
        ag_res = tools_lib.execute_tool("generate_cipher_dossier", {"cipher": "present", "run_solvers": False}, ctx)
        assert ag_res["ok"] is True and ag_res["result"]["kat_verification"]["ok"] is True
    finally:
        conn.close()

    # 4. Web routes
    client = create_app(db_path=db_path).test_client()
    r_detail = client.get("/ciphers/present")
    assert r_detail.status_code == 200 and "/ciphers/present/dossier" in r_detail.get_data(as_text=True)

    r_page = client.get("/ciphers/present/dossier?solvers=0")
    assert r_page.status_code == 200 and "综合安全体检档案" in r_page.get_data(as_text=True)

    r_api = client.get("/api/ciphers/present/dossier?solvers=0")
    assert r_api.status_code == 200 and r_api.get_json()["ok"] is True

    r_md = client.get("/api/ciphers/scarf/dossier.md")
    assert r_md.status_code == 200 and "SCARF" in r_md.get_data(as_text=True)

    r_tex = client.get("/api/ciphers/scarf/dossier.tex")
    assert r_tex.status_code == 200 and "\\section{Security Dossier:" in r_tex.get_data(as_text=True)

    # 5. MCP Server >= 61 native tools (`symagent_cipher_dossier`)
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 61 and "symagent_cipher_dossier" in mcp_names

    mcp_call = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_cipher_dossier", "arguments": {"cipher": "scarf", "run_solvers": False}},
        },
        db_path=db_path,
    )
    assert mcp_call["result"]["isError"] is False
    payload = json.loads(mcp_call["result"]["content"][0]["text"])
    assert payload["ok"] is True and payload["kat_verification"]["ok"] is True


def test_wave39_cli_dossier(tmp_path: Path, capsys):
    out_md = tmp_path / "aes.md"
    out_tex = tmp_path / "aes.tex"
    out_bib = tmp_path / "aes.bib"
    rc = cli.main(["dossier", "aes", "--no-solvers", "--out-md", str(out_md), "--out-tex", str(out_tex), "--out-bib", str(out_bib)])
    assert rc == 0
    assert out_md.is_file() and "AES" in out_md.read_text(encoding="utf-8")
    assert out_tex.is_file() and "\\section{Security Dossier:" in out_tex.read_text(encoding="utf-8")
    assert out_bib.is_file() and "@" in out_bib.read_text(encoding="utf-8")
    assert "综合安全体检档案" in capsys.readouterr().out
