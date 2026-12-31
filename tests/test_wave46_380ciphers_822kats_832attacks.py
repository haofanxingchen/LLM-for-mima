"""Wave-46 Tests: 8 New Landmark Symmetric Primitives (Vistrutah-256, ChiLow-32, ChiChi-64,
QARMAv2-128, Poseidon2-BabyBear, ISAP-K-128a, TinyJAMBU-256, Romulus-H) reaching
380/380 Ciphers, 822/822 Verified KATs, 275 Standards (100% linkage), and 832 Verified Attacks.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import ciphers as ciphers_lib
from symagent import health, kb, platform_audit, scorecard, teacher_audit
from symagent.analysis import kb_freshness_auditor
from symagent.config import DB_PATH
from symagent.db import init_db

NEW_SLUGS = (
    "vistrutah",
    "chilow",
    "chichi",
    "qarmav2-128",
    "poseidon2-babybear",
    "isap-k-128a",
    "tinyjambu-256",
    "romulus-h",
)


def test_wave46_380_ciphers_822_kats_and_832_attacks(tmp_path: Path):
    db_path = tmp_path / "wave46.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        st = kb.stats(conn)
        assert st["ciphers"] >= 380
        assert st["verified_vectors"] >= 822
        assert st["standards"] >= 275
        assert st["attacks"] >= 832

        sup = set(ciphers_lib.supported())
        for sl in NEW_SLUGS:
            assert sl in sup, f"missing supported cipher: {sl}"

        # Live KAT verification across all 380 ciphers
        vec = health.verify_vectors(conn)
        assert vec["failed"] == 0 and vec["skipped"] == 0
        assert vec["passed"] >= 822

        # 100.0% KB score, 380/380 spec_complete, 100% access_model, 0 platform issues, 17/17 kb-audit
        sc = scorecard.build(conn, include_graph=False)
        assert sc["scores"]["sub_scores"]["kb"] == 100.0
        assert sc["scores"]["kb_parts"]["cipher_has_standard"] == 100.0
        assert sc["scores"]["kb_parts"]["probability_coverage"] == 100.0

        ta = teacher_audit.build(conn)
        assert ta["summary"]["spec_complete"] == ta["summary"]["ciphers"]
        assert ta["attacks"]["fields"]["with_access_model"] == ta["attacks"]["fields"]["total"]
        assert ta["attacks"]["fields"]["balanced_relevant_filled"] == ta["attacks"]["fields"]["balanced_expected"]

        pa = platform_audit.build(conn)
        assert pa["attack_consistency"]["issues"] == []

        aud = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert aud["all_verified"] is True and aud["total_issues"] == 0
    finally:
        conn.close()
