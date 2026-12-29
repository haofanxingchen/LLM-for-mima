"""Shared pytest configuration & fast fixtures for SymAgent CI acceleration.

1. When running in parallel via `pytest -n auto` (`pytest-xdist`), each worker gets
   its own isolated copy of `data/symagent.sqlite3` via `SYMAGENT_DB`, preventing
   SQLite write-lock contention across concurrent test workers.
2. Provides `isolated_ingested_db` (copies a ready SQLite DB in ~2ms instead of
   re-running 15-second `kb.ingest_all()` inside every test).
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest


def pytest_configure(config: pytest.Config) -> None:
    worker = os.environ.get("PYTEST_XDIST_WORKER")
    if worker and not os.environ.get("SYMAGENT_DB"):
        root = Path(__file__).resolve().parents[1]
        base_db = root / "data" / "symagent.sqlite3"
        if base_db.exists():
            tmp_dir = Path(tempfile.gettempdir()) / "symagent_xdist_dbs"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            worker_db = tmp_dir / f"symagent_{worker}_{os.getpid()}.sqlite3"
            shutil.copy2(base_db, worker_db)
            os.environ["SYMAGENT_DB"] = str(worker_db)


@pytest.fixture(scope="session")
def ingested_db_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Return a read-only template SQLite DB pre-populated with the full SymAgent KB."""
    from symagent import config as cfg, db as db_lib, kb as kb_lib

    tpl_dir = tmp_path_factory.mktemp("symagent_db_tpl")
    tpl_path = tpl_dir / "template.sqlite3"
    if cfg.DB_PATH.exists() and cfg.DB_PATH.stat().st_size > 100_000:
        shutil.copy2(cfg.DB_PATH, tpl_path)
    else:
        conn = db_lib.init_db(tpl_path)
        try:
            kb_lib.ingest_all(conn)
        finally:
            conn.close()
    return tpl_path


@pytest.fixture
def isolated_ingested_db(ingested_db_template: Path, tmp_path: Path) -> Path:
    """Fast (~2ms) per-test isolated copy of the fully ingested SymAgent SQLite DB."""
    dest = tmp_path / "symagent_test.sqlite3"
    shutil.copy2(ingested_db_template, dest)
    return dest
