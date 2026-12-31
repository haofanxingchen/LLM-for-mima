"""Wave-24 Tests: Global Web UX Polish, Light/Dark Theme, Toast/Shortcuts/Copy-Code/Sortable-Tables,
Multi-Select Cipher Compare Tray, Per-Paper BibTeX API, Literature Deep-Link Filter,
Web AutoPipeline Launcher, and Stale-UI-Count Elimination.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from symagent import kb
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def seeded_db_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("wave24_base") / "template.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, base)
        init_db(base).close()
    else:
        conn = init_db(base)
        kb.ingest_all(conn)
        conn.close()
    return base


def _clone_db(tmp_path: Path, template_db: Path) -> Path:
    db_path = tmp_path / "wave24.sqlite3"
    shutil.copy2(template_db, db_path)
    init_db(db_path).close()
    return db_path


def test_global_ux_theme_toasts_shortcuts_and_no_stale_counts(tmp_path: Path, seeded_db_template: Path):
    db_path = _clone_db(tmp_path, seeded_db_template)
    client = create_app(db_path=db_path).test_client()

    r_home = client.get("/")
    assert r_home.status_code == 200
    h = r_home.get_data(as_text=True)
    # Global UX elements from base.html
    assert "global-theme-toggle" in h
    assert "shortcuts-modal" in h
    assert "sym-toast-wrap" in h
    assert "symagentExportTableCsv" in h
    assert "sym-top-btn" in h
    # Live status badges & zero stale "80 篇" count
    assert "防撞车监控:" in h and "待审草稿:" in h
    assert "80 篇复现" not in h

    # /team has zero stale "80 篇" count
    r_team = client.get("/team")
    assert r_team.status_code == 200
    assert "80 篇论文复现" not in r_team.get_data(as_text=True)

    # Light mode stylesheet rule present
    r_css = client.get("/static/style.css")
    assert r_css.status_code == 200
    assert '[data-theme="light"]' in r_css.get_data(as_text=True)


def test_ciphers_dynamic_families_compare_tray_and_sortable(tmp_path: Path, seeded_db_template: Path):
    db_path = _clone_db(tmp_path, seeded_db_template)
    client = create_app(db_path=db_path).test_client()

    r = client.get("/ciphers")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert 'id="cipher-table" data-sortable' in html
    assert "compare-tray" in html
    assert "cipher-export-csv" in html
    # Dynamic families include tweakable (e.g. hctr2)
    assert 'data-fam="tweakable"' in html


def test_literature_deeplink_bibtex_api_and_benchmarks_sortable(tmp_path: Path, seeded_db_template: Path):
    db_path = _clone_db(tmp_path, seeded_db_template)
    client = create_app(db_path=db_path).test_client()

    r_lit = client.get("/literature?q=ascon")
    assert r_lit.status_code == 200
    html = r_lit.get_data(as_text=True)
    assert 'value="ascon"' in html
    assert 'id="lit-table" data-sortable' in html
    assert "lit-bib-btn" in html
    assert "inbox-section" in html

    # Single-paper BibTeX endpoint
    conn = init_db(db_path)
    slug = conn.execute("SELECT slug FROM papers LIMIT 1").fetchone()[0]
    conn.close()
    r_bib = client.get(f"/api/papers/{slug}/bibtex")
    assert r_bib.status_code == 200
    assert "@" in r_bib.get_data(as_text=True)
    assert client.get("/api/papers/nonexistent-paper-xyz-999/bibtex").status_code == 404

    # Benchmarks sortable + CSV
    r_bm = client.get("/benchmarks")
    assert r_bm.status_code == 200
    bm_html = r_bm.get_data(as_text=True)
    assert 'id="bm-table" data-sortable' in bm_html and "bm-export-csv" in bm_html


def test_web_director_autopipeline_panel_and_anchors(tmp_path: Path, seeded_db_template: Path):
    db_path = _clone_db(tmp_path, seeded_db_template)
    client = create_app(db_path=db_path).test_client()

    r_dir = client.get("/director")
    assert r_dir.status_code == 200
    d_html = r_dir.get_data(as_text=True)
    assert "ap-run-btn" in d_html and "/api/autopipeline/run" in d_html

    r_rg = client.get("/research-gate")
    assert r_rg.status_code == 200
    rg_html = r_rg.get_data(as_text=True)
    assert 'id="watchlist-section"' in rg_html and 'id="inbox-section"' in rg_html

    # Smoke test POST /api/autopipeline/run via Web API
    r_ap = client.post(
        "/api/autopipeline/run",
        json={
            "topics": ["研究 Poseidon2 零知识哈希 CICO 代数安全性"],
            "mode": "local",
            "online_prior_art": False,
            "paper_style": "zh_thesis",
            "register_watchlist": True,
        },
    )
    assert r_ap.status_code == 200
    data = r_ap.get_json()
    assert data["ok"] is True and data["completed_count"] == 1
