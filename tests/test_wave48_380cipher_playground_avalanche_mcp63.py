"""Wave-48 Tests: Interactive 380-Cipher Live Playground & Bit-Flip Avalanche Debugger
(Core engine across block/TBC/AEAD/stream/hash/ZK families, Web UI & REST API,
cipher_detail button, CLI `symagent playground`, Agent Tool #95, MCP Tool #63).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from symagent import cli, kb, mcp_server, playground
from symagent.agent import tools as agent_tools
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def _copy_db(tmp_path: Path):
    db_path = tmp_path / "wave48.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)
    return db_path, conn


def test_wave48_380cipher_playground_web_cli_agent95_mcp63(tmp_path: Path, capsys):
    db_path, conn = _copy_db(tmp_path)
    try:
        # 1. All 380 implemented ciphers available in playground
        items = playground.list_playground_ciphers(conn)
        assert len(items) >= 380

        # 2. Live run + roundtrip + bit-flip avalanche across diverse families (incl. new Wave-46 ciphers)
        sample_slugs = [
            "aes", "present", "sm4", "ascon-aead128", "chacha20", "sha3",
            "vistrutah", "chilow", "chichi", "qarmav2-128", "poseidon2-babybear",
            "isap-k-128a", "tinyjambu-256", "romulus-h",
        ]
        for slug in sample_slugs:
            res = playground.run_cipher_playground(conn, slug, flip_target="plaintext", flip_bit=0, sweep_bits=8)
            assert res["ok"] is True, f"playground failed on {slug}: {res}"
            assert res["roundtrip_ok"] is True, f"roundtrip failed on {slug}"
            assert res["matches_official_kat"] is True, f"default KAT mismatch on {slug}"
            assert res["avalanche"]["total_output_bits"] > 0
            assert res["avalanche"]["hamming_distance_bits"] > 0, f"zero avalanche on {slug}"
            assert res["sac_sweep"] is not None and res["sac_sweep"]["bits_tested"] == 8

        # 3. Key-flip on keyed cipher + graceful plaintext fallback on keyless hash
        kf = playground.run_cipher_playground(conn, "aes", flip_target="key", flip_bit=3)
        assert kf["ok"] is True and kf["avalanche"]["flip_target"] == "key"
        assert kf["avalanche"]["hamming_distance_bits"] > 0

        hf = playground.run_cipher_playground(conn, "sha3", flip_target="key", flip_bit=0)
        assert hf["ok"] is True and hf["avalanche"]["flip_target"] == "plaintext"
        assert hf["avalanche"]["fallback_note"]

        # 4. Agent Tool #95 & MCP Tool #63
        tool_names = [t["function"]["name"] for t in agent_tools.TOOL_SCHEMAS]
        assert len(tool_names) >= 95
        assert "run_cipher_playground" in tool_names
        ctx = agent_tools.ToolContext(conn=conn)
        ares = agent_tools.execute_tool("run_cipher_playground", {"cipher": "present", "flip_bit": 1, "sweep_bits": 4}, ctx)
        assert ares["ok"] is True
        assert ares["result"]["matches_official_kat"] is True
        assert ares["result"]["sac_sweep"]["bits_tested"] == 4

        mcp_names = [t["name"] for t in mcp_server.MCP_TOOLS]
        assert len(mcp_names) >= 63
        assert "symagent_cipher_playground" in mcp_names
        mres = mcp_server.call_tool("symagent_cipher_playground", {"cipher": "ascon-aead128", "sweep_bits": 4}, db_path=db_path)
        assert mres["ok"] is True and mres["roundtrip_ok"] is True
    finally:
        conn.close()

    # 5. Web UI, REST APIs, cipher_detail link & Quick-Jump integration
    client = create_app(db_path=db_path).test_client()
    r_pg = client.get("/playground?cipher=chilow")
    assert r_pg.status_code == 200
    assert "实时加解密与比特翻转雪崩调试器" in r_pg.get_data(as_text=True)

    r_def = client.get("/api/playground/defaults/vistrutah")
    assert r_def.status_code == 200
    assert r_def.get_json()["ok"] is True

    r_run = client.post("/api/playground/run", json={"cipher": "present", "flip_target": "key", "flip_bit": 5, "sweep_bits": 8})
    assert r_run.status_code == 200
    r_js = r_run.get_json()
    assert r_js["ok"] is True and r_js["roundtrip_ok"] is True and r_js["avalanche"]["flip_target"] == "key"

    r_det = client.get("/ciphers/present")
    assert r_det.status_code == 200
    assert "/playground?cipher=present" in r_det.get_data(as_text=True)

    r_qj = client.get("/api/quick-jump?q=playground")
    assert r_qj.status_code == 200
    assert any(it["url"] == "/playground" for it in r_qj.get_json()["items"])

    # 6. CLI `symagent playground present --sweep 4 --json`
    rc = cli.main(["playground", "present", "--sweep", "4", "--json"])
    assert rc == 0
    cli_js = json.loads(capsys.readouterr().out)
    assert cli_js["ok"] is True and cli_js["matches_official_kat"] is True and cli_js["sac_sweep"]["bits_tested"] == 4
