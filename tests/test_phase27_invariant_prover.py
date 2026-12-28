"""Phase 27 regression tests: Automated Nonlinear Invariant, Invariant Subspace &
Subspace Trail Prover (32x4-bit S-box classifier, live full-16r MIDORI-64 quadratic
nonlinear invariant, live full-48r PRINTcipher-48 CP-SAT codim-30 invariant subspace,
live AES-128 Grassi subspace trail), /formal-studio, /api/invariant-audit.json,
CLI `symagent invariant`, MCP tool #31 (`symagent_invariant_audit`), and Web Console.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from symagent import cli, db, mcp_server, web_console
from symagent.analysis import invariant_subspace_prover as isp
from symagent.web.app import create_app


def test_invariant_and_subspace_prover_core():
    res = isp.audit_all_invariants()
    assert res["all_verified"] is True

    sb4 = res["sbox4_audit"]
    assert sb4["total_sboxes_4bit"] >= 32
    assert sb4["subspaces_checked_per_sbox"] == 65
    assert sb4["count_with_quadratic_invariant"] >= 10

    md = res["midori64_nonlinear_invariant"]
    assert md["verified"] is True
    assert md["rounds_penetrated"] == 16
    assert md["weak_key_space_log2"] == 64
    assert md["weak_key_invariant_probability"] == 1.0
    assert md["mixcolumns_exact_invariant"] is True

    pc = res["printcipher48_invariant_subspace"]
    assert pc["verified"] is True
    assert pc["rounds_penetrated"] == 48
    assert pc["subspace_codim"] == 30
    assert pc["weak_key_hits"] == pc["weak_key_samples"]
    assert pc["random_key_hits"] == 0

    ae = res["aes128_subspace_trail"]
    assert ae["verified"] is True
    assert ae["r1_constant_bytes"] == 12
    assert ae["r3_balanced_bytes"] == 16
    assert ae["r5_control_balanced_bytes"] <= 2


def test_formal_studio_invariant_web_and_api():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        r_api = client.get("/api/invariant-audit.json")
        assert r_api.status_code == 200
        data = r_api.get_json()
        assert data["all_verified"] is True
        assert data["midori64_nonlinear_invariant"]["weak_key_space_log2"] == 64

        r_page = client.get("/formal-studio")
        assert r_page.status_code == 200
        html = r_page.get_data(as_text=True)
        assert "MIDORI-64 全 16 轮二次非线性不变量" in html
        assert "PRINTcipher-48 全 48 轮 CP-SAT 不变子空间" in html


def test_cli_mcp_and_console_invariant(capsys):
    names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_invariant_audit" in names
    assert len(mcp_server.MCP_TOOLS) >= 31

    r_mcp = mcp_server.call_tool("symagent_invariant_audit", {"mode": "midori", "samples": 200})
    assert r_mcp["verified"] is True and r_mcp["weak_key_invariant_probability"] == 1.0

    rc = cli.main(["invariant", "--mode", "printcipher", "--samples", "200", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] is True and out["subspace_codim"] == 30

    conn = db.connect()
    try:
        wc = web_console.run_workbench_action(conn, "invariant_audit", {})
        assert wc["ok"] is True
    finally:
        conn.close()
