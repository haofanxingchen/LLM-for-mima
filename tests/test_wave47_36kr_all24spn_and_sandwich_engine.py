"""Wave-47 Tests: 36-Cipher Key-Recovery Stitcher (100% 24/24 Unified SPN Coverage),
Exact BCT/DLCT Sandwich Boomerang & Differential-Linear Evaluator across SPN Ciphers,
Dossier & REST `/api/key-recovery/sandwich.json` Integration, and Refreshed Cache.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import dossier, kb
from symagent.analysis import key_recovery_stitcher as krs
from symagent.analysis import spn_ciphers
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_wave47_36_kr_ciphers_all_24_spn_and_bct_dlct_sandwich(tmp_path: Path):
    # 1. 36 total KR stitchers covering 100.0% (24/24) of ALL unified SPN ciphers!
    assert len(krs.ALL_STITCH_CIPHERS) >= 36
    assert set(spn_ciphers.ALL_SPN_SPECS.keys()).issubset(set(krs.STITCH_CIPHER_META.keys()))

    # 2. Verify concrete stitching + empirical diffusion envelope on newly added SPNs
    for slug in ("princev2", "qarmav2", "mantis", "gift-cofb", "noekeon", "serpent", "spongent", "photon"):
        st_res = krs.stitch_spn_key_recovery(slug, dist_rounds=1, r_in=1, r_out=1, timeout=8.0, empirical_trials=16)
        assert st_res["verified"] is True, f"KR stitch failed for {slug}"
        assert st_res["empirical_envelope_check"]["verified"] is True

    # 3. Verify Exact BCT/DLCT Sandwich Boomerang & DL evaluator on representative SPNs
    for slug in ("present", "gift", "skinny", "princev2", "qarmav2", "orthros"):
        sw = krs.evaluate_spn_sandwich_bounds(slug, r_upper=1, r_lower=1, timeout=8.0)
        assert sw["ok"] is True and sw["verified"] is True, f"sandwich failed for {slug}: {sw}"
        assert sw["split"]["total_rounds"] == 3
        assert sw["boomerang_sandwich"]["total_prob_log2"] is not None
        assert sw["boomerang_sandwich"]["valid_distinguisher"] is True
        assert sw["differential_linear_sandwich"]["total_corr_log2"] is not None
        assert sw["differential_linear_sandwich"]["valid_distinguisher"] is True

    # 4. Dossier & REST API integration
    db_path = tmp_path / "wave47.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)
    try:
        dos = dossier.generate_cipher_dossier(conn, "present", run_solvers=True)
        assert "spn_bct_dlct_sandwich" in dos["solver_audit"]["engines_executed"]
        assert "BCT/DLCT 三明治区分器" in dos["markdown"]
    finally:
        conn.close()

    client = create_app(db_path=db_path).test_client()
    r_sw = client.get("/api/key-recovery/sandwich.json?cipher=present&r_upper=1&r_lower=1")
    assert r_sw.status_code == 200
    js = r_sw.get_json()
    assert js["verified"] is True and js["boomerang_sandwich"]["valid_distinguisher"] is True
