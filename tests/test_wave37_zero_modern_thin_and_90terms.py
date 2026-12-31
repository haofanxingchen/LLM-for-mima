"""Wave-37 Tests: Zero Modern (2019+) Thin-Coverage Ciphers (768+ verified attacks,
100.0% probability coverage, 100.0% access_model, 100.0/100.0 KB readiness score)
and Expanded 90+ Bilingual Cryptanalysis Terms (`kb/terms.yaml`).
"""

from __future__ import annotations

from pathlib import Path

from symagent import kb, notifications, platform_audit, scorecard, teacher_audit
from symagent.analysis import kb_freshness_auditor
from symagent.db import init_db


def test_wave37_zero_modern_thin_ciphers_768_attacks_and_90_terms(tmp_path: Path):
    conn = init_db(tmp_path / "wave37.sqlite3")
    try:
        kb.ingest_all(conn)
        st = kb.stats(conn)
        assert st["ciphers"] >= 364
        assert st["attacks"] >= 768

        # Zero 2019+ modern ciphers left with <= 1 attack
        thin_2019 = conn.execute(
            """
            SELECT c.slug, COUNT(a.id) AS cnt
            FROM ciphers c
            LEFT JOIN attacks a ON a.cipher_slug = c.slug
            WHERE COALESCE(c.year, 0) >= 2019
            GROUP BY c.slug
            HAVING cnt <= 1
            """
        ).fetchall()
        assert len(thin_2019) == 0, f"Still thin 2019+ ciphers: {[dict(r) for r in thin_2019]}"

        # Gap hunter reports 0 thin_modern_ciphers and 100.0% KB readiness
        gaps = notifications.hunt_kb_and_research_gaps(conn, limit=15)
        assert gaps["kb_readiness_score"] == 100.0
        assert len(gaps["thin_modern_ciphers"]) == 0

        # Perfect 100.0/100.0 KB scorecard + 90+ bilingual terms + 100% access_model + 17/17 audit + 0 platform issues
        sc = scorecard.build(conn, include_graph=False)
        assert sc["kb"]["terms"] >= 90
        assert sc["scores"]["sub_scores"]["kb"] == 100.0
        assert sc["scores"]["kb_parts"]["probability_coverage"] == 100.0
        assert sc["scores"]["kb_parts"]["cipher_has_standard"] == 100.0

        ta = teacher_audit.build(conn)
        assert ta["attacks"]["fields"]["with_access_model"] == ta["attacks"]["fields"]["total"]
        assert ta["summary"]["spec_complete"] == ta["summary"]["ciphers"]

        pa = platform_audit.build(conn)
        assert pa["attack_consistency"]["issues"] == []

        ka = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert ka["all_verified"] is True and ka["total_issues"] == 0
    finally:
        conn.close()
