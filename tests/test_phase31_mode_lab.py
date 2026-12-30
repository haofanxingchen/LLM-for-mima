"""Phase 31 Regression Suite: 6-in-1 Live Mode-of-Operation, AEAD & Hash Security Lab."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from symagent import copilot, mcp_server, web_console
from symagent.agent import tools as agent_tools
from symagent.analysis import aead_mode_security_lab as mlab
from symagent.config import DB_PATH
from symagent.web.app import create_app


def test_mode_security_lab_all_six_attacks_and_defenses() -> None:
    res = mlab.run_mode_security_lab("all")
    assert res["all_verified"] is True
    assert res["labs_verified"] == 6
    labs = res["labs"]
    assert labs["cbc_padding"]["aes_exact_match"] is True
    assert labs["cbc_padding"]["sm4_exact_match"] is True
    assert labs["cbc_padding"]["etm_defense_rejected_tamper"] is True
    assert labs["gcm_forbidden"]["true_h_matches"] is True
    assert labs["gcm_forbidden"]["forged_plaintext_verified"] == "TRANSFER_$99999!"
    assert labs["gcm_forbidden"]["gcm_siv_resists_two_time_pad"] is True
    assert labs["cbcmac_splice"]["raw_cbcmac_forged"] is True
    assert labs["cbcmac_splice"]["ecbc_mac_immune"] is True
    assert labs["cbcmac_splice"]["cmac_immune"] is True
    assert labs["ocb2_forgery"]["ocb2_forged_verified"] is True
    assert labs["ocb2_forgery"]["ocb1_rejected_forgery"] is True
    assert labs["ocb2_forgery"]["ocb3_rejected_forgery"] is True
    assert labs["ctr_malleability"]["two_time_pad_xor_exact"] is True
    assert labs["ctr_malleability"]["ascon_aead128_rejected_1bit_flip"] is True
    assert labs["ctr_malleability"]["xaes_256_gcm_rejected_1bit_flip"] is True
    assert labs["length_extension"]["secret_key_known_to_attacker"] is False
    assert labs["length_extension"]["matches_victim_hashlib_sha256"] is True
    assert labs["length_extension"]["hmac_rejects_extension"] is True


def test_mode_lab_agent_mcp_workbench_copilot_cli() -> None:
    # 1. MCP tool #33
    tool_names = [t["name"] for t in mcp_server.MCP_TOOLS]
    assert "symagent_mode_security_lab" in tool_names
    mcp_res = mcp_server.call_tool("symagent_mode_security_lab", {"mode": "gcm_forbidden"})
    assert mcp_res["verified"] is True and mcp_res["labs_verified"] == 1

    # 2. Agent tool #41 enum & dispatch
    schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    assert "aead_mode_security_lab" in schema["function"]["parameters"]["properties"]["primitive"]["enum"]

    # 3. Workbench & Copilot
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        wb = web_console.run_workbench_action(conn, "mode_security_lab", {"mode": "length_extension"})
        assert wb["ok"] is True
        info, steps = copilot.build_autonomous_plan(conn, "演示 CBC 填充预言机与 SHA-256 长度扩展攻击")
        assert "mode_security_lab" in info["intents"]
        assert any(s["arguments"].get("primitive") == "aead_mode_security_lab" for s in steps)
    finally:
        conn.close()

    # 4. CLI mode-lab --json
    proc = subprocess.run(
        [sys.executable, "-m", "symagent", "mode-lab", "--mode", "ocb2_forgery", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(proc.stdout)
    assert payload["all_verified"] is True and payload["labs_verified"] == 1


def test_mode_lab_web_routes_and_exp13_report() -> None:
    app = create_app()
    client = app.test_client()

    r_page = client.get("/mode-lab")
    assert r_page.status_code == 200
    body = r_page.get_data(as_text=True)
    assert "Vaudenay CBC" in body and "Forbidden Attack" in body and "SHA-256" in body

    r_api = client.get("/api/mode-lab.json?mode=cbcmac_splice")
    assert r_api.status_code == 200
    data = r_api.get_json()
    assert data["all_verified"] is True and data["labs_verified"] == 1

    r_bench = client.get("/benchmarks-report")
    assert r_bench.status_code == 200
    bench_html = r_bench.get_data(as_text=True)
    assert "实验 13" in bench_html and any(m in bench_html for m in ("13 / 13", "14 / 14", "15 / 15", "16 / 16", "17 / 17", "18 / 18", "19 / 19", "20 / 20", "21 / 21"))
