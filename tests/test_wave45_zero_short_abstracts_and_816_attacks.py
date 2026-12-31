"""Wave-45 Tests: Zero Short Abstracts Across All 1,050 Papers (< 60 chars == 0)
and 32 New Verified Paper-Grounded Attacks (816+ Verified Attacks) Closing
Tweakable / Permutation / MAC Security Heatmap Hotspots.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import heatmap, kb, platform_audit, scorecard, teacher_audit
from symagent.analysis import kb_freshness_auditor
from symagent.config import DB_PATH
from symagent.db import init_db, query


def test_wave45_zero_short_abstracts_and_816_verified_attacks(tmp_path: Path):
    db_path = tmp_path / "wave45.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        # 1. Zero short abstracts (< 60 chars) across all 1,050 papers!
        papers = [dict(r) for r in query(conn, "SELECT slug, abstract FROM papers")]
        assert len(papers) >= 1050
        short = [p["slug"] for p in papers if len((p.get("abstract") or "").strip()) < 60]
        assert not short, f"expected 0 short abstracts (<60 chars), found: {short}"

        # 2. >= 816 verified attacks, 100.0% KB score, 100% access_model, 0 consistency issues, 17/17 kb-audit
        st = kb.stats(conn)
        assert st["attacks"] >= 816

        sc = scorecard.build(conn, include_graph=False)
        assert sc["scores"]["sub_scores"]["kb"] == 100.0

        ta = teacher_audit.build(conn)
        atk_f = ta["attacks"]["fields"]
        assert atk_f["with_access_model"] == atk_f["total"]
        assert atk_f["balanced_relevant_filled"] == atk_f["balanced_expected"]

        pa = platform_audit.build(conn)
        assert pa["attack_consistency"]["issues"] == []

        aud = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert aud["all_verified"] is True and aud["total_issues"] == 0

        # 3. Heatmap hotspots dramatically reduced (mac x linear, tweakable x linear/integral/mitm/quantum, permutation x diff/linear/quantum now filled!)
        hm = heatmap.build_security_heatmap(conn)
        by_fam = {row["family"]: {c["bucket"]: c["attack_count"] for c in row["cells"]} for row in hm["matrix"]}
        assert by_fam["mac"]["linear"] >= 1
        assert by_fam["tweakable"]["linear"] >= 1
        assert by_fam["tweakable"]["integral_cube"] >= 1
        assert by_fam["tweakable"]["mitm_biclique"] >= 1
        assert by_fam["tweakable"]["sca_quantum_ml"] >= 1
        assert by_fam["permutation"]["differential"] >= 1
        assert by_fam["permutation"]["linear"] >= 1
        assert by_fam["permutation"]["sca_quantum_ml"] >= 1
    finally:
        conn.close()
