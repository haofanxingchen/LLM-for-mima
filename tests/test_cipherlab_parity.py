"""Tests for CipherLab-parity upgrades: RIPEMD-128, Immutable Blind Review, Web Job Queue,
Enum Self-Correction, Jaccard Anti-Spin Guard, and Discipline #1 Role Tier Routing.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from symagent import blind_review, roles, web_jobs
from symagent.agent import loop as agent_loop
from symagent.agent import tools as agent_tools
from symagent.analysis import frontier_ciphers as fc
from symagent.ciphers.ripemd128 import ripemd128_digest
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_ripemd128_reference_and_dual_line_analysis() -> None:
    assert ripemd128_digest(b"").hex() == "cdf26213a150dc3ecb610f18f6b38b46"
    assert ripemd128_digest(b"abc").hex() == "c14a12199c66e4ba84636b0f69144c77"
    assert ripemd128_digest(b"message digest").hex() == "9e327b3d6e523062afc1132d7df9d1b8"
    res = fc.analyze_ripemd128_diff(steps=16, samples=32, seed=42)
    assert res["verified"] is True
    assert res["iso10118_kat_ok"] is True
    assert res["left_branch_mean_hw"] > 0
    assert res["right_branch_mean_hw"] > 0


def test_immutable_blind_review_protocol_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "blind_review.sqlite3"
    conn = init_db(db_path)
    try:
        # Phase 1: Start review — author claim is strictly sealed
        brief = blind_review.start_review(
            conn,
            title="ARIA Diffusion Branch Number Audit",
            challenge_spec="Compute exact byte branch number of ARIA 16x16 diffusion matrix A.",
            author_claim={"branch_number": 8, "involution": True},
            target_kind="cipher",
            target_id="aria",
            reviewer="verifier",
        )
        rid = brief["id"]
        assert brief["author_claim_sealed"] is True
        assert "author_claim" not in brief

        # Visible review must still hide author_claim before first draft
        pre = blind_review.get_review(conn, rid)
        assert pre is not None and pre["author_claim"] is None

        # Cannot reconcile before immutable first draft is sealed
        with pytest.raises(ValueError):
            blind_review.reconcile_review(conn, rid)

        # Seal immutable first draft
        sealed = blind_review.submit_first_draft(
            conn,
            rid,
            reviewer="verifier",
            independent_result={"branch_number": 8, "involution": True},
            reasoning="Exhaustive 2^16-1 mask verification yielded min weight 8 and A^2=I.",
        )
        assert sealed["status"] == "first_draft_sealed"
        assert len(sealed["first_draft_sha256"]) == 64

        # Immutable: second submission MUST be rejected
        with pytest.raises(ValueError):
            blind_review.submit_first_draft(
                conn,
                rid,
                reviewer="verifier",
                independent_result={"branch_number": 7},
                reasoning="Attempting tamper",
            )

        # Phase 2: Reconcile unseals author_claim & confirms agreement
        final = blind_review.reconcile_review(conn, rid, lead="lead")
        assert final["final_verdict"] == "confirmed"
        assert final["discrepancies"] == []
        assert final["author_claim"] == {"branch_number": 8, "involution": True}
        assert len(final["final_report_sha256"]) == 64

        # Discrepancy detection test
        b2 = blind_review.start_review(
            conn,
            title="Disputed Bound Check",
            challenge_spec="Check reduced rounds",
            author_claim={"rounds": 10},
        )
        blind_review.submit_first_draft(
            conn, b2["id"], reviewer="verifier",
            independent_result={"rounds": 8}, reasoning="Independent check gave 8 rounds",
        )
        fin2 = blind_review.reconcile_review(conn, b2["id"])
        assert fin2["final_verdict"] == "disputed"
        assert len(fin2["discrepancies"]) == 1
    finally:
        conn.close()


def test_web_jobs_queue_and_reviews_web_routes(tmp_path: Path) -> None:
    db_path = tmp_path / "web_jobs_test.sqlite3"
    shutil.copy2(DB_PATH, db_path)
    app = create_app(db_path=db_path)
    client = app.test_client()

    # /team & /reviews render cleanly
    assert client.get("/team").status_code == 200
    assert client.get("/reviews").status_code == 200

    # Submit queued job (background=False for deterministic sync test) + execute + retry + cancel
    r_sub = client.post(
        "/api/web-jobs/submit",
        json={
            "job_type": "frontier_demo",
            "title": "RIPEMD-128 Dual-Line Check",
            "params": {"demo": "ripemd128"},
            "background": False,
        },
    )
    assert r_sub.status_code == 200
    job_id = r_sub.get_json()["id"]

    conn = init_db(db_path)
    try:
        done = web_jobs.run_job_sync(conn, job_id)
        assert done["status"] == "completed"
        assert done["result"]["ok"] is True

        j2 = web_jobs.submit_job(
            conn, job_type="frontier_demo", title="Cancel Me",
            params={"demo": "ripemd128"}, start_background=False,
        )
        cancelled = web_jobs.cancel_job(conn, j2["id"])
        assert cancelled["status"] == "cancelled"
    finally:
        conn.close()

    assert len(client.get("/api/web-jobs").get_json()) >= 2


def test_enum_self_correction_jaccard_guard_and_discipline_1(tmp_path: Path) -> None:
    conn = init_db(tmp_path / "guards.sqlite3")
    try:
        ctx = agent_tools.ToolContext(conn=conn, workspace=tmp_path / "ws")
        # Misspelled enum value triggers actionable self-correction hint
        out = agent_tools.execute_tool(
            "run_advanced_primitive",
            {"primitive": "export_formal", "cipher": "speck"},
            ctx,
        )
        assert out["ok"] is False
        assert "export_formal_models" in str(out["result"])
    finally:
        conn.close()

    # Jaccard near-duplicate prose detection
    assert agent_loop.jaccard_similarity(
        "我将继续检查 PRESENT 的 4 轮差分特征概率",
        "我将继续检查 PRESENT 的 4 轮差分特征结果",
    ) >= 0.70
    assert agent_loop.jaccard_similarity("hello world", "completely different sentence") < 0.2

    # Discipline #1 role model tier routing
    cfg = {"model": "deepseek-chat", "reasoning_model": "deepseek-reasoner", "fast_model": "deepseek-chat"}
    r_lead = roles.route_role_model("lead", cfg)
    r_scout = roles.route_role_model("scout", cfg)
    assert r_lead["tier"] == "reasoning" and r_lead["discipline_1_protected"] is True
    assert r_lead["model"] == "deepseek-reasoner"
    assert r_scout["tier"] == "fast" and r_scout["model"] == "deepseek-chat"
