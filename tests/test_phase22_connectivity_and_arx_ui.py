"""Phase 22 regression tests: Exact BCT/FBCT/DLCT 54-S-box connectivity engine,
interactive /arx-explorer Web dashboard, /api/arx-calc.json, /api/connectivity.json,
CLI `symagent connectivity`, MCP tool #29, and Agent engine #37.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from symagent import cli, mcp_server
from symagent.analysis import connectivity_analyzer
from symagent.web.app import create_app


def test_exact_bct_fbct_dlct_54_sboxes():
    res = connectivity_analyzer.audit_all_sbox_connectivity(bits="all")
    assert res["verified"] is True
    assert res["algorithm_proof"]["verified"] is True
    assert res["count_4bit"] >= 30
    assert res["count_8bit"] >= 24
    assert res["total_sboxes"] >= 54
    aes_b = res["aes_canonical_bounds"]
    assert aes_b is not None
    assert aes_b["du"] == 4
    assert aes_b["bct_uniformity"] == 6
    assert aes_b["fbct_uniformity"] == 4
    assert aes_b["dlct_uniformity"] == 16
    assert aes_b["matches_eurocrypt2018_2019_tosc2020"] is True
    # MIBS 4-bit S-box uniquely attains 4-bit boomerang uniformity beta=6 among all 30 4-bit boxes
    mibs_row = next(x for x in res["sboxes_4bit"] if x["slug"] == "mibs")
    assert mibs_row["boomerang_uniformity"] == 6
    assert mibs_row["feistel_boomerang_uniformity"] == 4
    assert mibs_row["dlct_uniformity"] == 4


def test_arx_explorer_and_connectivity_web_routes():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        # Live interactive Lipmaa-Moriai XDP+ & Wallen LAC+ API
        calc_r = client.get("/api/arx-calc.json?n=16&a=0x8000&b=0x8000&c=0x0000")
        assert calc_r.status_code == 200
        cd = calc_r.get_json()
        assert cd["xdp_possible"] is True
        assert cd["xdp_log2_prob"] == 0.0

        calc_l = client.get("/api/arx-calc.json?n=16&a=0x0001&b=0x0001&c=0x0001")
        assert calc_l.status_code == 200
        cl = calc_l.get_json()
        assert cl["lac_nonzero"] is True
        assert abs(cl["lac_correlation"]) == 1.0

        # Filtered connectivity API (fast)
        conn_r = client.get("/api/connectivity.json?bits=8&cipher=aes")
        assert conn_r.status_code == 200
        cj = conn_r.get_json()
        assert cj["verified"] is True
        assert cj["count_8bit"] == 1
        assert cj["sboxes_8bit"][0]["boomerang_uniformity"] == 6

        # Full /arx-explorer interactive dashboard page
        page_r = client.get("/arx-explorer")
        assert page_r.status_code == 200
        html = page_r.get_data(as_text=True)
        assert "Lipmaa" in html
        assert "BCT" in html and "FBCT" in html and "DLCT" in html
        assert "SPECK32" in html


def test_mcp_and_cli_connectivity(capsys):
    names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_connectivity_audit" in names
    assert len(mcp_server.MCP_TOOLS) >= 29

    res = mcp_server.call_tool("symagent_connectivity_audit", {"bits": "4", "cipher": "mibs"})
    assert res["verified"] is True
    assert res["sboxes_4bit"][0]["boomerang_uniformity"] == 6

    rc = cli.main(["connectivity", "--bits", "8", "--cipher", "sm4", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] is True
    assert out["sboxes_8bit"][0]["boomerang_uniformity"] == 6
    assert out["sboxes_8bit"][0]["feistel_boomerang_uniformity"] == 4
    assert out["sboxes_8bit"][0]["dlct_uniformity"] == 16
