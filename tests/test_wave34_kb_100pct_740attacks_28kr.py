"""Wave-34 Tests: Perfect 100.0/100.0 KB Readiness Score (100% probability_coverage +
100% standard linkage + 100% KAT verification), 740+ verified attacks (closing all 15
modern thin-coverage primitives), and 28-Cipher Key-Recovery Stitcher (`forkskinny`,
`saturnin`, `orthros`, `spook`).
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import kb, platform_audit, scorecard, teacher_audit
from symagent.analysis import kb_freshness_auditor
from symagent.analysis import key_recovery_stitcher as krs
from symagent.config import DB_PATH
from symagent.db import init_db


def test_wave34_kb_100pct_score_740_attacks_and_audits(tmp_path: Path):
    db_path = tmp_path / "wave34.sqlite3"
    conn = init_db(db_path)
    try:
        kb.ingest_all(conn)
        st = kb.stats(conn)
        assert st["ciphers"] >= 364
        assert st["attacks"] >= 740
        assert st["standards"] >= 265

        sc = scorecard.build(conn, include_graph=False)
        kb_parts = sc["scores"]["kb_parts"]
        assert kb_parts["cipher_has_standard"] == 100.0
        assert kb_parts["cipher_has_verified_attack"] == 100.0
        assert kb_parts["cipher_has_capability"] == 100.0
        assert kb_parts["probability_coverage"] == 100.0
        assert sc["scores"]["sub_scores"]["kb"] == 100.0

        # Strict 17/17 KB audit & zero platform/teacher audit regressions
        ka = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert ka["all_verified"] is True and ka["total_issues"] == 0

        ta = teacher_audit.build(conn)
        assert ta["summary"]["spec_complete"] == ta["summary"]["ciphers"]
        assert ta["summary"]["spec_partial"] == 0

        pa = platform_audit.build(conn)
        assert pa["attack_consistency"]["issues"] == []
    finally:
        conn.close()


def test_wave34_28_cipher_key_recovery_stitcher():
    assert len(krs.ALL_STITCH_CIPHERS) >= 28
    for slug in ("forkskinny", "saturnin", "orthros", "spook"):
        assert slug in krs.ALL_STITCH_CIPHERS
        res = krs.stitch_spn_key_recovery(slug, dist_rounds=1, r_in=1, r_out=1, timeout=15.0, empirical_trials=16)
        assert res["verified"] is True
        assert res["empirical_envelope_check"]["verified"] is True
        assert res["stitching"]["total_attacked_rounds"] == 3
