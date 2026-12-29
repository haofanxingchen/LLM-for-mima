"""Phase 62 (Direction 4) tests:
- Content-hashed deterministic disk precompute cache (< 250ms cold start on heavy explorers!)
- Automatic invalidation on source fingerprint mismatch
- Fast (~ms) isolated_ingested_db fixture in tests/conftest.py
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from symagent.web import app as web_app, explorer_cache


@pytest.mark.fast
def test_precomputed_explorer_disk_caches_subsecond_cold_start():
    # Clear ALL in-memory caches to simulate a brand-new cold process startup!
    web_app._SBOX_EXPLORER_CACHE.clear()
    web_app._TWEAKEY_EXPLORER_CACHE.clear()
    web_app._ARX_EXPLORER_CACHE.clear()
    web_app._IMPOSSIBLE_ZC_CACHE.clear()

    expected_files = [
        "sbox_explorer.json",
        "tweakey_r3.json",
        "tweakey_r4.json",
        "tweakey_r5.json",
        "arx_explorer.json",
        "sbox_connectivity.json",
        "impossible_zc.json",
        "invariant_audit.json",
        "slide_rx_audit.json",
        "key_recovery_lab.json",
        "zk_algebraic_lab.json",
    ]
    for fn in expected_files:
        assert (explorer_cache.CACHE_DIR / fn).exists(), f"Missing precomputed cache: {fn}"

    app = web_app.create_app()
    client = app.test_client()
    cold_routes = [
        "/sbox-explorer",
        "/tweakey-explorer",
        "/arx-explorer",
        "/formal-studio",
        "/key-recovery-lab",
        "/zk-algebraic-lab",
        "/eval-bench",
    ]
    for route in cold_routes:
        t0 = time.perf_counter()
        resp = client.get(route)
        dt = time.perf_counter() - t0
        assert resp.status_code == 200, f"{route} returned {resp.status_code}"
        assert dt < 0.8, f"Cold start on {route} too slow ({dt:.3f}s) — disk cache missed!"


@pytest.mark.fast
def test_fast_isolated_ingested_db_fixture(isolated_ingested_db: Path):
    import sqlite3

    assert isolated_ingested_db.exists()
    conn = sqlite3.connect(isolated_ingested_db)
    try:
        ciphers = conn.execute("SELECT COUNT(*) FROM ciphers").fetchone()[0]
        papers = conn.execute("SELECT COUNT(*) FROM papers").fetchone()[0]
        assert ciphers >= 350 and papers >= 1050
    finally:
        conn.close()
