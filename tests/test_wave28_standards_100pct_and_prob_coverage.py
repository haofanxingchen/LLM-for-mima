"""Wave-28 Tests: 100% Cipher-to-Standard Linkage (356+/356+, 260+ Standards),
Paper-Grounded probability_log2 Enrichment (>= 80% coverage, KB readiness >= 96%),
and Zero Audit / Consistency Regressions.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import kb, platform_audit, scorecard, teacher_audit
from symagent.analysis import kb_freshness_auditor
from symagent.config import DB_PATH
from symagent.db import init_db


def test_wave28_100pct_standards_and_probability_enrichment(tmp_path: Path):
    db_path = tmp_path / "wave28.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)
    try:
        st = kb.stats(conn)
        assert st["standards"] >= 260

        sc = scorecard.build(conn)
        kb_parts = sc["scores"]["kb_parts"]
        assert kb_parts["vector_verified"] == 100.0
        assert kb_parts["cipher_has_vector"] == 100.0
        assert kb_parts["cipher_has_standard"] == 100.0
        assert kb_parts["cipher_has_verified_attack"] == 100.0
        assert kb_parts["cipher_has_capability"] == 100.0
        assert kb_parts["probability_coverage"] >= 80.0
        assert sc["scores"]["sub_scores"]["kb"] >= 96.0

        # Audit invariants remain 100% clean
        audit = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert audit["all_verified"] is True and audit["total_issues"] == 0

        ta = teacher_audit.build(conn)
        assert ta["summary"]["spec_complete"] == ta["summary"]["ciphers"]
        assert ta["summary"]["spec_partial"] == 0

        pa = platform_audit.build(conn)
        assert pa["attack_consistency"]["issues"] == []
    finally:
        conn.close()
