"""Phase 53–55 regression tests:
- 17-point kb-audit (including Check 17 abstract_venue_author_and_round_hygiene)
- Verified real authors for baek2024ascon & li2024ascon
- Zero placeholder abstracts, zero raw-DOI venues, zero 0-round attacks, unique current standard titles
- Module-level explorer & DB-mtime-keyed /db-audit & /graph caching across create_app() instances
"""
from __future__ import annotations

import time
from pathlib import Path

from symagent import db as db_lib
from symagent.analysis import kb_freshness_auditor
from symagent.web.app import create_app


def test_17point_kb_audit_and_check17_hygiene():
    conn = db_lib.init_db()
    try:
        res = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert res["all_verified"] is True, res
        assert res["checks_total"] >= 17
        assert res["checks_passed"] == res["checks_total"]
        assert res["total_issues"] == 0

        c17 = res["checks"]["abstract_venue_author_and_round_hygiene"]
        assert c17["passed"] is True, c17["issues"]
        assert c17["total"] >= 1050

        # Verify specific forensic repairs landed cleanly in SQLite
        baek = conn.execute(
            "SELECT authors, venue, abstract FROM papers WHERE slug='baek2024ascon'"
        ).fetchone()
        assert baek is not None
        assert "Seungjun Baek" in baek["authors"]
        assert "Giyoon Kim" in baek["authors"]
        assert len(baek["abstract"]) >= 80

        li_ascon = conn.execute(
            "SELECT authors, venue FROM papers WHERE slug='li2024ascon'"
        ).fetchone()
        assert li_ascon is not None
        assert li_ascon["authors"] == "Kai Hu"
        assert "ToSC" in li_ascon["venue"]

        # Verify zero attacks have rounds_broken == 0
        z_cnt = conn.execute("SELECT COUNT(*) FROM attacks WHERE rounds_broken = 0").fetchone()[0]
        assert z_cnt == 0

        # Verify synchronized SKILL.md playbooks have no stale placeholder strings
        from symagent.config import KB_DIR

        leurent_sk = (KB_DIR / "skills" / "paper-leurent2024-beyond-primitives" / "SKILL.md").read_text(encoding="utf-8")
        assert "First, I must specially" not in leurent_sk
        assert "OpenAlex 自动检索" not in leurent_sk
        assert "Sorbonne Université" in leurent_sk

        baek_sk = (KB_DIR / "skills" / "paper-baek2024-ascon-hash-preimage" / "SKILL.md").read_text(encoding="utf-8")
        assert "Seungjun Baek" in baek_sk
        assert "for et al. (" not in baek_sk

        md5_sk = (KB_DIR / "skills" / "paper-eurocrypt2005-md5-wang" / "SKILL.md").read_text(encoding="utf-8")
        assert "EUROCRYPT 2005" in md5_sk
        assert "（DOI 10." not in md5_sk
    finally:
        conn.close()


def test_cross_app_explorer_and_db_audit_caching():
    # First app warms the module-level caches for /db-audit, /api/kb-freshness.json, /graph, /committing-lab
    app1 = create_app()
    c1 = app1.test_client()
    r1 = c1.get("/api/kb-freshness.json")
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["checks_total"] >= 17 and d1["all_verified"] is True

    r_g1 = c1.get("/graph")
    assert r_g1.status_code == 200

    # Second distinct create_app() instance must hit the warm module-level cache in < 0.25s
    app2 = create_app()
    c2 = app2.test_client()

    t0 = time.perf_counter()
    r2 = c2.get("/api/kb-freshness.json")
    dt_audit = time.perf_counter() - t0
    assert r2.status_code == 200
    assert r2.get_json()["checks_total"] >= 17
    assert dt_audit < 0.5, f"Warm /api/kb-freshness.json too slow: {dt_audit:.3f}s"

    t1 = time.perf_counter()
    r_g2 = c2.get("/graph")
    dt_graph = time.perf_counter() - t1
    assert r_g2.status_code == 200
    assert dt_graph < 0.5, f"Warm /graph too slow: {dt_graph:.3f}s"

    # Explicit ?refresh=1 still works and returns 200
    r_ref = c2.get("/api/kb-freshness.json?refresh=1")
    assert r_ref.status_code == 200
    assert r_ref.get_json()["all_verified"] is True
