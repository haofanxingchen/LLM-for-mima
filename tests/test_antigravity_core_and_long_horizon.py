"""Tests for Antigravity MCP core integration, 76/76 attack complexity frontiers,
and persistent long-horizon autonomous discovery missions.
"""

from __future__ import annotations

import json
from pathlib import Path

from symagent import kb, long_horizon, mcp_server
from symagent.cli import build_parser
from symagent.db import init_db
from symagent.web.app import create_app


def test_all_76_ciphers_have_latest_attack_complexity_frontier(tmp_path: Path):
    conn = init_db(tmp_path / "frontier76.sqlite3")
    kb.ingest_all(conn)
    frontiers = long_horizon.list_all_attack_frontiers(conn)
    assert len(frontiers) >= 76
    missing = [f["cipher_slug"] for f in frontiers if f["attack_count"] == 0]
    assert missing == [], f"ciphers missing attack complexity records: {missing}"

    # Spot-check newly added ciphers (preserve both 2006 Joux forgery and 2020 committing SOTA)
    gcm = long_horizon.get_cipher_attack_frontier(conn, "aes-gcm")
    assert gcm["best_attack"]["attack_type"] in ("forgery", "committing-cmt")
    assert any(a["attack_type"] == "forgery" and a["year"] == 2006 for a in gcm["attacks"])

    smk = long_horizon.get_cipher_attack_frontier(conn, "simeck")
    assert smk["best_rounds_reached"] >= 22
    assert smk["security_margin_pct"] is not None
    conn.close()


def test_long_horizon_mission_discovery_dedup_and_stop(tmp_path: Path):
    db_path = tmp_path / "lh.sqlite3"
    conn = init_db(db_path)
    kb.ingest_all(conn)

    # AES-GCM nonce-reuse analyzer triggers a verified discovery within 2 iterations
    m = long_horizon.create_mission(
        conn,
        goal="自主验证 AES-GCM Nonce 重用伪造并记录边界",
        cipher_slug="aes-gcm",
        direction="auto",
        max_iterations=10,
        stop_on_discovery=True,
    )
    res = long_horizon.run_mission(conn, m["id"], max_steps=5)
    assert res["status"] == "discovered"
    assert res["discovery_count"] >= 1
    assert res["current_iteration"] >= 2
    # Every attempt must have a unique deduplication signature
    sigs = [a["signature"] for a in res["attempts"]]
    assert len(sigs) == len(set(sigs))

    # Create another mission and test clean stop
    m2 = long_horizon.create_mission(
        conn,
        goal="探索 Simeck32/64 差分偏差",
        cipher_slug="simeck",
        direction="differential",
        max_iterations=15,
        stop_on_discovery=False,
    )
    res2 = long_horizon.run_mission(conn, m2["id"], max_steps=2)
    assert res2["current_iteration"] == 2
    stopped = long_horizon.stop_mission(conn, m2["id"])
    assert stopped["status"] == "stopped"
    conn.close()


def test_antigravity_mcp_jsonrpc_server(tmp_path: Path):
    db_path = tmp_path / "mcp.sqlite3"
    conn = init_db(db_path)
    kb.ingest_all(conn)
    conn.close()

    init_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, db_path=db_path)
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == "symagent-mcp"

    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, db_path=db_path)
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"symagent_cipher_frontier", "symagent_mission_start", "symagent_reproduce_paper", "symagent_search_kb"} <= tool_names

    call_fr = mcp_server.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "symagent_cipher_frontier", "arguments": {"cipher": "turboshake"}}},
        db_path=db_path,
    )
    assert call_fr["result"]["isError"] is False
    payload = json.loads(call_fr["result"]["content"][0]["text"])
    assert payload["cipher_slug"] == "turboshake"
    assert payload["attack_count"] >= 1

    call_m = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "symagent_mission_start",
                "arguments": {"goal": "MCP 驱动探索 AES-GCM", "cipher": "aes-gcm", "initial_steps": 3, "stop_on_discovery": True},
            },
        },
        db_path=db_path,
    )
    assert call_m["result"]["isError"] is False
    m_out = json.loads(call_m["result"]["content"][0]["text"])
    assert m_out["status"] == "discovered"


def test_web_missions_and_frontier_endpoints_and_cli(tmp_path: Path):
    db_path = tmp_path / "web_lh.sqlite3"
    conn = init_db(db_path)
    kb.ingest_all(conn)
    conn.close()

    app = create_app(db_path=db_path)
    client = app.test_client()

    assert client.get("/missions").status_code == 200
    assert "长程自主探索引擎" in client.get("/missions").get_data(as_text=True)

    r_fr = client.get("/api/frontiers")
    assert r_fr.status_code == 200
    assert len(r_fr.get_json()) >= 76

    r_c = client.get("/ciphers/aes-gcm")
    assert r_c.status_code == 200
    assert "最新已知最佳攻击复杂度前沿" in r_c.get_data(as_text=True)

    r_start = client.post(
        "/api/missions/start",
        json={"cipher": "aes-gcm", "goal": "Web 同步试跑", "background": False, "steps": 2, "stop_on_discovery": True},
    )
    assert r_start.status_code == 200
    data = r_start.get_json()
    assert data["ok"] is True
    assert data["mission"]["status"] == "discovered"

    parser = build_parser()
    choices = parser._subparsers._group_actions[0].choices
    for cmd in ("mcp", "attack-frontier", "mission"):
        assert cmd in choices
