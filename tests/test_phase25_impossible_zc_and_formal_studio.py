"""Phase 25 regression tests: 14-cipher Impossible-Differential & Zero-Correlation
prover (CP-SAT SPN + 5-symbol U-Method GFN), interactive /formal-studio,
/api/formal-export.json, /api/formal-download, CLI `symagent impossible-zc`,
and MCP tool #30 (`symagent_impossible_zc`).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from symagent import cli, mcp_server
from symagent.analysis import impossible_zc_analyzer as iz
from symagent.web.app import create_app


def test_14_cipher_impossible_and_zc_prover():
    res = iz.audit_all_impossible_and_zc()
    assert res["all_verified"] is True
    assert res["spn_count"] >= 8
    assert res["gfn_count"] >= 6

    spn_map = {x["cipher"]: x for x in res["spn_items"]}
    assert spn_map["aes"]["id_rounds_proven"] == 4 and spn_map["aes"]["zc_rounds_proven"] == 4
    assert spn_map["skinny"]["id_rounds_proven"] == 11 and spn_map["skinny"]["zc_rounds_proven"] == 9
    assert spn_map["midori"]["id_rounds_proven"] == 6 and spn_map["midori"]["zc_rounds_proven"] == 6
    assert spn_map["craft"]["id_rounds_proven"] == 13 and spn_map["craft"]["zc_rounds_proven"] == 13

    gfn_map = {x["cipher"]: x for x in res["gfn_items"]}
    assert gfn_map["feistel-bijective"]["max_proven_id_rounds"] == 5
    assert gfn_map["clefia"]["max_proven_id_rounds"] == 9
    assert gfn_map["lblock"]["max_proven_id_rounds"] == 14
    assert gfn_map["twine"]["max_proven_id_rounds"] == 14
    assert gfn_map["lilliput"]["max_proven_id_rounds"] == 8
    assert gfn_map["warp"]["max_proven_id_rounds"] == 21


def test_formal_studio_web_and_download():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        # 4-format live export JSON (SPECK32 2r with PySAT + Z3 verification)
        r_exp = client.get("/api/formal-export.json?preset=speck32&rounds=2")
        assert r_exp.status_code == 200
        d = r_exp.get_json()
        assert d["verified"] is True
        for fmt in ("dimacs_cnf", "smt_lib2", "cplex_lp", "minizinc"):
            assert fmt in d["exports"] and len(d["exports"][fmt]["content"]) > 50

        # Direct download endpoint
        r_dl = client.get("/api/formal-download?preset=present&rounds=1&fmt=smt_lib2")
        assert r_dl.status_code == 200
        assert "(check-sat)" in r_dl.get_data(as_text=True)

        # Full /formal-studio HTML page
        r_page = client.get("/formal-studio")
        assert r_page.status_code == 200
        html = r_page.get_data(as_text=True)
        assert "DIMACS CNF" in html and "U-Method" in html and "WARP-128" in html


def test_mcp_and_cli_impossible_zc(capsys):
    names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_impossible_zc" in names
    assert len(mcp_server.MCP_TOOLS) >= 30

    r_mcp = mcp_server.call_tool("symagent_impossible_zc", {"cipher": "warp"})
    assert r_mcp["verified"] is True and r_mcp["max_proven_id_rounds"] == 21

    rc = cli.main(["impossible-zc", "--cipher", "clefia", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] is True and out["max_proven_id_rounds"] == 9
