"""Wave-29 Tests: 8 Frontier 2025-2026 Symmetric Primitives (364 Ciphers, 790+ Verified KATs),
265+ Standards (100% Linkage), 725+ Verified Attacks, and Full 17-Dim KB + Teacher + Platform Audit.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import ciphers, health, kb, platform_audit, scorecard, teacher_audit
from symagent.analysis import kb_freshness_auditor
from symagent.config import DB_PATH
from symagent.db import init_db


WAVE29_SLUGS = (
    "aegis-128x4",
    "snow-vi",
    "hctr2-256",
    "sm4-gcm-siv",
    "aes-gcm-siv-256",
    "ascon-80pq",
    "qarma128",
    "romulus-m",
)


def test_wave29_364_ciphers_kats_725_attacks_and_audits(tmp_path: Path):
    db_path = tmp_path / "wave29.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)
    try:
        st = kb.stats(conn)
        assert st["ciphers"] >= 364
        assert st["verified_vectors"] >= 790
        assert st["attacks"] >= 725
        assert st["standards"] >= 265

        # Every new cipher is registered & passes all its KAT vectors
        supported = set(ciphers.supported())
        v_all = health.verify_vectors(conn)
        assert v_all["passed"] >= 790 and v_all["failed"] == 0 and v_all["skipped"] == 0
        for slug in WAVE29_SLUGS:
            assert slug in supported
            slug_items = [it for it in v_all["items"] if it["cipher"] == slug]
            assert len(slug_items) >= 2 and all(it["status"] == "pass" for it in slug_items)

        # Exact official RFC 8452 Appendix C.2 TV1 check for AES-256-GCM-SIV
        c_siv = ciphers.create_cipher(
            "aes-gcm-siv-256",
            "0100000000000000000000000000000000000000000000000000000000000000",
            nonce_hex="030000000000000000000000",
        )
        assert c_siv.encrypt_hex("") == "07f5f4169bbf55a8400cd47ea6fd400f"

        # 100% standard linkage + high probability coverage + clean audits
        sc = scorecard.build(conn)
        assert sc["scores"]["kb_parts"]["cipher_has_standard"] == 100.0
        assert sc["scores"]["kb_parts"]["vector_verified"] == 100.0
        assert sc["scores"]["sub_scores"]["kb"] >= 96.0

        audit = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert audit["all_verified"] is True and audit["total_issues"] == 0

        ta = teacher_audit.build(conn)
        assert ta["summary"]["spec_complete"] == ta["summary"]["ciphers"]
        assert ta["summary"]["spec_partial"] == 0

        pa = platform_audit.build(conn)
        assert pa["attack_consistency"]["issues"] == []
    finally:
        conn.close()
