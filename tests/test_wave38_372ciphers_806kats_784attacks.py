"""Wave-38 Tests: 8 Landmark Primitives (372 Ciphers, 806/806 KATs, 270+ Standards with
100.0% Cipher-to-Standard Linkage, 784+ Verified Attacks, 100.0/100.0 KB Readiness Score,
and 17/17 KB Audit Zero Issues).
"""

from __future__ import annotations

from pathlib import Path

from symagent import health, kb, platform_audit, scorecard, teacher_audit
from symagent.analysis import kb_freshness_auditor
from symagent.db import init_db

WAVE38_SLUGS = ("esch256", "esch384", "turboshake256", "colm", "aez", "grendel", "scarf", "bipbip")


def test_wave38_372_ciphers_806_kats_784_attacks_and_100pct_kb(tmp_path: Path):
    conn = init_db(tmp_path / "wave38.sqlite3")
    try:
        kb.ingest_all(conn)
        st = kb.stats(conn)
        assert st["ciphers"] >= 372
        assert st["standards"] >= 270
        assert st["attacks"] >= 784

        # Verify all 806+ KATs pass with 0 failures & 0 skips (including all 8 new ciphers)
        vres = health.verify_vectors(conn)
        assert vres["failed"] == 0 and vres["skipped"] == 0
        assert vres["passed"] >= 806
        verified_slugs = {it["cipher"] for it in vres["items"] if it["status"] == "pass"}
        for slug in WAVE38_SLUGS:
            assert slug in verified_slugs, f"{slug} missing from passed KATs"

        # Perfect 100.0/100.0 KB scorecard across all 6 sub-metrics
        sc = scorecard.build(conn, include_graph=False)
        kb_parts = sc["scores"]["kb_parts"]
        assert kb_parts["vector_verified"] == 100.0
        assert kb_parts["cipher_has_standard"] == 100.0
        assert kb_parts["cipher_has_verified_attack"] == 100.0
        assert kb_parts["cipher_has_capability"] == 100.0
        assert kb_parts["probability_coverage"] == 100.0
        assert sc["scores"]["sub_scores"]["kb"] == 100.0

        # Strict 17/17 KB audit, teacher_audit (372/372 spec & 100% access_model), platform_audit (0 issues)
        ka = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert ka["all_verified"] is True and ka["total_issues"] == 0

        ta = teacher_audit.build(conn)
        assert ta["summary"]["spec_complete"] == ta["summary"]["ciphers"]
        assert ta["summary"]["spec_partial"] == 0
        assert ta["attacks"]["fields"]["with_access_model"] == ta["attacks"]["fields"]["total"]

        pa = platform_audit.build(conn)
        assert pa["attack_consistency"]["issues"] == []
    finally:
        conn.close()
