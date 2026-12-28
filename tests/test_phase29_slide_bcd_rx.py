"""Phase 29 regression tests: 64r Slide & Alternating Slide Attack Prover,
TEA/DES/PRINCE Related-Key & Reflection Symmetries, 56x S-Box BCD Algebraic
Degree & PRESENT-64 2r Zero-Sum, Exact Daum/Ashur-Liu RX-Differential Prover,
/formal-studio Section 5, /api/slide-rx-audit.json, CLI `symagent slide-rx`,
MCP #32 (`symagent_slide_rx_audit`), and Workbench `slide_rx_audit`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from symagent import cli, db, mcp_server, web_console
from symagent.analysis import algebraic_slide_prover as asp
from symagent.web.app import create_app


def test_slide_symmetry_bcd_rx_prover_core():
    res = asp.audit_all_algebraic_slide_rx()
    assert res["all_verified"] is True

    sl = res["slide_attacks"]
    assert sl["verified"] is True
    assert sl["standard_slide"]["recovered_key_hex"] == "0xa7"
    assert sl["alternating_2period_slide"]["verified"] is True

    rk = res["related_key_symmetries"]
    assert rk["verified"] is True
    assert rk["tea_equivalent_keys"]["verified"] is True
    assert rk["des_key_symmetries"]["weak_keys_involutions"] == "4/4"
    assert rk["des_key_symmetries"]["semi_weak_pairs_verified"] == "6/6"
    assert rk["prince_alpha_reflection"]["verified"] is True

    bcd = res["higher_order_bcd"]
    assert bcd["verified"] is True
    assert bcd["aes_sbox_max_degree"] == 7
    assert bcd["present_sbox_max_degree"] == 3
    assert bcd["live_present_higher_order"]["r2_balanced_bits"] == 64

    rx = res["rx_differential"]
    assert rx["verified"] is True
    assert rx["daum_formula_exact_matches"] == "18/18"
    assert rx["rxdp_4bit_exact_matches"] == "4096/4096"
    assert rx["speck32_3r_live_rx"]["aligned_z_score"] >= 15.0


def test_formal_studio_slide_rx_web_and_api():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        r_api = client.get("/api/slide-rx-audit.json")
        assert r_api.status_code == 200
        d = r_api.get_json()
        assert d["all_verified"] is True
        assert d["rx_differential"]["rxdp_4bit_exact_matches"] == "4096/4096"

        r_page = client.get("/formal-studio")
        assert r_page.status_code == 200
        html = r_page.get_data(as_text=True)
        assert "64 轮滑动攻击" in html
        assert "4096/4096" in html


def test_cli_mcp_and_console_slide_rx(capsys):
    names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_slide_rx_audit" in names
    assert len(mcp_server.MCP_TOOLS) >= 32

    r_mcp = mcp_server.call_tool("symagent_slide_rx_audit", {"mode": "rx"})
    assert r_mcp["verified"] is True and r_mcp["rxdp_4bit_exact_matches"] == "4096/4096"

    rc = cli.main(["slide-rx", "--mode", "symmetry", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] is True and out["prince_alpha_reflection"]["verified"] is True

    conn = db.connect()
    try:
        wc = web_console.run_workbench_action(conn, "slide_rx_audit", {})
        assert wc["ok"] is True
    finally:
        conn.close()
