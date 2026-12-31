"""Wave-25 Tests: Automated `kb-sync` Full-Sync Pipeline, 100% Literature Taxonomy Normalization
(0 unclassified papers & 0 missing 2024+ coverage subcategories), 701+ Verified Attack Benchmarks,
Web `/api/kb/sync` + `/db-audit` Sync Button, CLI `kb-sync`, and MCP Server Tool #55 (`symagent_kb_sync`).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from symagent import cli, coverage, kb, kb_sync, mcp_server
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def synced_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    db_path = tmp_path_factory.mktemp("wave25") / "wave25.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)
    conn.close()
    return db_path


def test_kb_zero_unclassified_papers_zero_coverage_gaps_and_701_verified_attacks(synced_db: Path):
    conn = init_db(synced_db)
    try:
        st = kb.stats(conn)
        assert st["ciphers"] >= 356
        assert st["papers"] >= 1050
        assert st["attacks"] >= 701
        assert st["verified_vectors"] >= 774

        # Zero unclassified papers in the entire 1,050-paper KB
        unclassified = int(
            conn.execute(
                "SELECT COUNT(*) FROM papers WHERE category IS NULL OR subcategory IS NULL OR TRIM(category)='' OR TRIM(subcategory)=''"
            ).fetchone()[0]
        )
        assert unclassified == 0

        # Zero missing 2024+ coverage subcategories
        cov = coverage.paper_coverage(conn, start_year=2024)
        assert cov["recent_papers"] >= 318
        assert len((cov.get("gaps") or {}).get("missing_subcategories") or []) == 0

        # Spot-check newly added 2024-2026 verified attacks
        row_chacha = conn.execute(
            "SELECT rounds_broken, time_log2, verified FROM attacks WHERE cipher_slug='chacha20' AND source_slug='eprint-2026-1837'"
        ).fetchone()
        assert row_chacha is not None and row_chacha["verified"] == 1 and row_chacha["rounds_broken"] == 7

        row_triv = conn.execute(
            "SELECT rounds_broken, verified FROM attacks WHERE cipher_slug='trivium' AND source_slug='eprint-2024-342'"
        ).fetchone()
        assert row_triv is not None and row_triv["verified"] == 1 and row_triv["rounds_broken"] == 848
    finally:
        conn.close()


def test_kb_sync_pipeline_web_api_cli_and_mcp_55(tmp_path: Path, synced_db: Path):
    db_copy = tmp_path / "sync_test.sqlite3"
    shutil.copy2(synced_db, db_copy)

    # 1. Direct kb_sync run (without overwriting repo docs during test)
    conn = init_db(db_copy)
    try:
        res = kb_sync.run_kb_sync(conn, export_artifacts=False, fix_fts=True, normalize_taxonomy=False)
        assert res["ok"] is True
        assert res["validation"]["errors"] == 0
        assert res["kb_audit"]["all_verified"] is True
        assert res["kb_audit"]["total_issues"] == 0
        assert res["unclassified_papers"] == 0
        assert res["coverage_2024_plus"]["missing_subcategories_count"] == 0

        # Also verify cipher_attack_rounds.md exporter produces all 356 ciphers & 701+ attacks
        rounds_md = tmp_path / "cipher_attack_rounds.md"
        rinfo = kb_sync.export_cipher_attack_rounds_md(conn, rounds_md)
        assert rinfo["ciphers"] >= 356 and rinfo["attacks"] >= 701 and rinfo["papers"] >= 1050
        txt = rounds_md.read_text(encoding="utf-8")
        assert f"{rinfo['ciphers']} 种对称密码算法" in txt and "aegis-128x2" in txt and "hctr2" in txt
    finally:
        conn.close()

    # 2. Web /db-audit button & POST /api/kb/sync
    client = create_app(db_path=db_copy).test_client()
    r_page = client.get("/db-audit")
    assert r_page.status_code == 200 and "kb-sync-btn" in r_page.get_data(as_text=True)

    r_api = client.post("/api/kb/sync", json={"export_artifacts": False, "fix_fts": True})
    assert r_api.status_code == 200
    d = r_api.get_json()
    assert d["ok"] is True and d["kb_audit"]["all_verified"] is True

    # 3. CLI parser exposes `kb-sync`
    parser = cli.build_parser()
    assert "kb-sync" in parser._subparsers._group_actions[0].choices

    # 4. MCP Server >= 55 native tools (`symagent_kb_sync`)
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_copy)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 55
    assert "symagent_kb_sync" in mcp_names

    call_resp = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_kb_sync", "arguments": {"export_artifacts": False, "fix_fts": False}},
        },
        db_path=db_copy,
    )
    assert call_resp["result"]["isError"] is False
    mcp_data = json.loads(call_resp["result"]["content"][0]["text"])
    assert mcp_data["ok"] is True and mcp_data["unclassified_papers"] == 0
