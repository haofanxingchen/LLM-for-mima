"""Wave-49 Tests: One-Click Portfolio Security Assessment Engine
(8 curated standards portfolios + custom lists, live KAT verification, CSV/LaTeX exports,
Web UI & REST APIs, CLI `symagent portfolio`, Agent Tool #96, MCP Tool #64).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from symagent import cli, kb, mcp_server, portfolio
from symagent.agent import tools as agent_tools
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def _copy_db(tmp_path: Path):
    db_path = tmp_path / "wave49.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)
    return db_path, conn


def test_wave49_portfolio_engine_8presets_web_cli_agent96_mcp64(tmp_path: Path, capsys):
    db_path, conn = _copy_db(tmp_path)
    try:
        presets = portfolio.list_portfolios()
        assert len(presets) == 8

        # 1. Verify ALL 8 curated portfolios have 0 missing slugs and 100.0% live KAT pass rate!
        for p in presets:
            rep = portfolio.assess_cipher_portfolio(conn, portfolio=p["id"], run_kats=True)
            assert rep["ok"] is True
            assert rep["summary"]["missing_slugs"] == [], f"Missing slugs in {p['id']}: {rep['summary']['missing_slugs']}"
            assert rep["summary"]["cipher_count"] == p["count"]
            assert rep["summary"]["kat_pass_rate_pct"] == 100.0, f"KAT failure in {p['id']}"
            assert rep["summary"]["avg_security_margin_pct"] is not None

        # 2. Custom cipher list + CSV & LaTeX exports
        custom = portfolio.assess_cipher_portfolio(conn, ciphers="aes,sm4,chilow,vistrutah,poseidon2-babybear", run_kats=True)
        assert custom["summary"]["cipher_count"] == 5
        assert custom["summary"]["kat_pass_rate_pct"] == 100.0
        csv_txt = portfolio.to_csv(custom)
        assert "chilow" in csv_txt and "vistrutah" in csv_txt
        tex_txt = portfolio.to_latex_table(custom)
        assert r"\begin{table}" in tex_txt and r"\toprule" in tex_txt and "Vistrutah" in tex_txt

        # 3. Agent Tool #96 & MCP Tool #64
        tool_names = [t["function"]["name"] for t in agent_tools.TOOL_SCHEMAS]
        assert len(tool_names) >= 96
        assert "assess_cipher_portfolio" in tool_names
        ctx = agent_tools.ToolContext(conn=conn)
        ares = agent_tools.execute_tool("assess_cipher_portfolio", {"portfolio": "china-gm", "include_latex": True}, ctx)
        assert ares["ok"] is True and ares["result"]["summary"]["kat_pass_rate_pct"] == 100.0
        assert r"\toprule" in ares["result"]["latex_table"]

        mcp_names = [t["name"] for t in mcp_server.MCP_TOOLS]
        assert len(mcp_names) >= 64
        assert "symagent_portfolio_audit" in mcp_names
        mres = mcp_server.call_tool("symagent_portfolio_audit", {"portfolio": "pqc-256bit", "include_csv": True}, db_path=db_path)
        assert mres["ok"] is True and mres["summary"]["pq_ready_count"] == mres["summary"]["cipher_count"]
        assert "vistrutah" in mres["csv"]
    finally:
        conn.close()

    # 4. Web UI, REST APIs, CSV/LaTeX downloads & Quick-Jump
    client = create_app(db_path=db_path).test_client()
    r_html = client.get("/portfolio?preset=low-latency-tbc")
    assert r_html.status_code == 200
    assert "一键对称密码组合安全评估引擎" in r_html.get_data(as_text=True)

    r_api = client.get("/api/portfolio?preset=zk-stark-hashes")
    assert r_api.status_code == 200
    assert r_api.get_json()["summary"]["kat_pass_rate_pct"] == 100.0

    r_csv = client.get("/api/portfolio.csv?preset=5g-telecom")
    assert r_csv.status_code == 200 and "snow-vi" in r_csv.get_data(as_text=True)

    r_tex = client.get("/api/portfolio.tex?ciphers=aes,sm4,ascon-aead128")
    assert r_tex.status_code == 200 and r"\begin{table}" in r_tex.get_data(as_text=True)

    r_qj = client.get("/api/quick-jump?q=portfolio")
    assert r_qj.status_code == 200
    assert any(it["url"] == "/portfolio" for it in r_qj.get_json()["items"])

    # 5. CLI `symagent portfolio`
    out_csv = tmp_path / "lwc.csv"
    out_tex = tmp_path / "lwc.tex"
    rc = cli.main(["portfolio", "--preset", "nist-lwc-finalists", "--out-csv", str(out_csv), "--out-tex", str(out_tex), "--json"])
    assert rc == 0
    cli_js = json.loads(capsys.readouterr().out)
    assert cli_js["summary"]["cipher_count"] == 14 and cli_js["summary"]["kat_pass_rate_pct"] == 100.0
    assert out_csv.exists() and out_tex.exists()
