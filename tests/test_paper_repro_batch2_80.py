"""Tests for batch-2 next-gen primitives, 100% executable method cards (0 reference-only),
Web /skills & /api/repro-papers endpoints, sha3_trail.verify_trail fix, and batch-2 reproductions.
"""

from __future__ import annotations

import json
from pathlib import Path

from symagent import db_audit, kb, skills
from symagent.agent import tools
from symagent.analysis import nextgen_primitives as ngp
from symagent.analysis import paper_repro_batch2 as b2
from symagent.analysis import paper_repro_suite as prs
from symagent.analysis import sha3_trail
from symagent.config import ROOT
from symagent.db import init_db
from symagent.web.app import create_app


def test_six_nextgen_primitives_verified():
    # 1. Monomial prediction + division consistency
    mp = ngp.monomial_prediction_spn("present", rounds=2, active_bits=(0, 1, 2, 3), keys=3, seed=42)
    assert mp["verified"] is True
    assert mp["zero_monomial_bits_count"] == 64
    assert mp["division_subset_consistent"] is True

    # 2. Fast correlation LFSR attack (100% exact secret initial state recovery)
    fca = ngp.fast_correlation_lfsr_attack(taps=(10, 3), bias_epsilon=0.25, keystream_len=768, seed=42)
    assert fca["verified"] is True
    assert fca["post_bp_ber"] == 0.0
    assert fca["exact_state_recovered"] is True

    # 3. Splice-and-Cut MITM Preimage Attack (scaled 16-bit DM)
    mitm = ngp.mitm_preimage_md(target_digest=0xBEEF, chunk_bits=10, seed=42)
    assert mitm["verified"] is True
    assert mitm["speedup_factor"] > 50.0
    assert mitm["preimages_found"] >= 1

    # 4. Invariant Subspace & Nonlinear Invariants (MIDORI-64 exact 4 dim-2 cosets, PRINCE alternating)
    inv_m = ngp.detect_invariant_subspace("midori")
    inv_p = ngp.detect_invariant_subspace("prince")
    assert inv_m["verified"] is True
    assert inv_m["dim2_coset_transitions"] == 4
    assert inv_p["c1_alternating_invariant_exists"] is True

    # 5. Truncated differential & Related-Tweakey cancellation on SKINNY
    t_sk = ngp.truncated_diff_search("skinny", rounds=6, related_tweakey=False)
    t_rtk = ngp.truncated_diff_search("skinny", rounds=6, related_tweakey=True, max_tk_cancellations=2)
    assert t_sk["verified"] is True and t_rtk["verified"] is True
    assert t_rtk["min_active_cells"] < t_sk["min_active_cells"]

    # 6. Sponge truncated collision & Ascon 2r 5-bit zero-sum
    sp_a = ngp.sponge_truncated_collision_and_zerosum("ascon", trunc_bits=16, zero_sum_rounds=2, zero_sum_cube_bits=5)
    sp_s = ngp.sponge_truncated_collision_and_zerosum("sha3", trunc_bits=16)
    assert sp_a["verified"] is True and sp_a["zero_sum_balanced_lanes"] == 5
    assert sp_s["verified"] is True and sp_s["collision_verified"] is True


def test_zero_reference_only_method_cards_and_80_papers(tmp_path):
    conn = init_db(tmp_path / "full80.sqlite3")
    stats = kb.ingest_all(conn)
    assert stats["method_cards"] >= 34
    assert stats["papers"] >= 406
    assert stats["skills"] >= 217

    ref_only = conn.execute("SELECT slug FROM method_cards WHERE status='reference-only'").fetchall()
    assert ref_only == [], f"unexpected reference-only method cards: {[r['slug'] for r in ref_only]}"

    audit = db_audit.audit(conn)
    assert audit["fts"]["ok"] is True
    assert audit["duplicates"]["papers"]["title_groups_count"] == 0
    conn.close()

    # Check batch-2 distinctness and receipts
    assert len(b2.REPRODUCTIONS_BATCH2) == 40
    receipts_b2 = json.loads((ROOT / "data" / "repro_batch2_40_results.json").read_text(encoding="utf-8"))
    assert len(receipts_b2) == 40
    assert all(v["verified"] is True for v in receipts_b2.values())

    # Check sha3_trail.verify_trail exists (regression test for bug fix)
    assert callable(sha3_trail.verify_trail)


def test_fast_batch2_repros_tools_and_web_skills(tmp_path):
    fast_b2 = [
        "curated-2025-des-ml-linear",
        "eprint-2026-2382",
        "arxiv-2605-27535",
        "eprint-2025-1670",
        "eprint-2024-877",
        "eprint-2015-1165",
        "eprint-2026-2913",
        "eprint-2019-147",
        "eprint-2026-3159-aes-superbox-spectral",
        "eprint-2009-479",
        "arxiv-2306-02642",
    ]
    for slug in fast_b2:
        res = prs.run_reproduction(slug)
        assert res["verified"] is True, f"batch-2 live repro failed: {slug}"

    # Tool dispatch for new nextgen primitives
    db_path = tmp_path / "web80.sqlite3"
    conn = init_db(db_path)
    kb.ingest_all(conn)
    ctx = tools.ToolContext(conn=conn, workspace=tmp_path)
    for prim in ("fast_correlation_lfsr", "mitm_preimage", "invariant_subspace", "truncated_diff", "sponge_collision_zerosum"):
        out = tools.execute_tool("run_advanced_primitive", {"primitive": prim, "cipher": "midori"}, ctx)
        assert out["ok"] is True, f"tool primitive failed: {prim} -> {out}"
    conn.close()

    # Web UI /skills, /skills/<slug>, /api/skills, /api/repro-papers
    app = create_app(db_path)
    client = app.test_client()
    r1 = client.get("/skills?only=runnable")
    assert r1.status_code == 200
    assert "paper-eprint-2024-877-multi-sample-fca" in r1.get_data(as_text=True)

    r2 = client.get("/skills/paper-eprint-2024-877-multi-sample-fca")
    assert r2.status_code == 200
    assert "Meier" in r2.get_data(as_text=True)

    r3 = client.get("/api/repro-papers")
    assert r3.status_code == 200
    assert len(r3.get_json()) >= 160

    r4 = client.get("/api/skills?only=runnable")
    assert r4.status_code == 200
    assert len(r4.get_json()) >= 80
