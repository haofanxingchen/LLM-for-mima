import json

from symagent import evidence, review
from symagent.db import init_db
from symagent.research import pipeline


def test_review_records_llm_evidence(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    exp = pipeline.create_experiment(conn, "sm4", "differential", 4)
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=? WHERE id=?",
        (pipeline.jdump({"rounds": 4, "probability_log2": -6.0, "verified": True}), exp["id"]),
    )
    conn.commit()
    monkeypatch.setattr(review, "load_config", lambda: {
        "llm": {"provider": "fake", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 2000}
    })
    payload = {
        "verdict": "revise",
        "scores": {"soundness": 4, "reproducibility": 4, "novelty": 1,
                   "significance": 2, "clarity": 4},
        "summary": "baseline only",
        "required_checks": ["compare with 2025 SM4 paper"],
        "claim_boundary": "characteristic, not key recovery",
        "must_not_claim": ["first", "novel"],
    }

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            return {"choices": [{"message": {"content": json.dumps(payload)}}],
                    "usage": {"total_tokens": 100}}

    monkeypatch.setattr(review, "LLMClient", FakeClient)
    result = review.review_experiment(conn, str(exp["id"]))
    assert result["ok"] is True
    assert result["verdict"] == "revise"
    assert result["evidence_id"]
    rows = evidence.list_evidence(conn, experiment_id=exp["id"])
    assert any(r["kind"] == "llm_review" for r in rows)
    conn.close()


def test_offline_rubric_review_records_evidence(tmp_path):
    conn = init_db(tmp_path / "offline_review.sqlite3")
    exp = pipeline.create_experiment(conn, "present", "differential", 2)
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=? WHERE id=?",
        (pipeline.jdump({"rounds": 2, "probability_log2": -4.0, "verified": True}), exp["id"]),
    )
    conn.commit()
    evidence.record_evidence(conn, "experiment_bundle", {"experiment_id": exp["id"]}, experiment_id=exp["id"])
    evidence.record_evidence(conn, "reproduction_check", {"ok": True}, experiment_id=exp["id"])

    result = review.review_experiment(conn, str(exp["id"]), offline=True)
    assert result["ok"] is True
    assert result["mode"] == "offline"
    assert result["reviewer"] == "deterministic-rubric-offline"
    assert result["verdict"] in ("accept", "revise", "reject")
    assert result["evidence_id"]
    rows = evidence.list_evidence(conn, experiment_id=exp["id"])
    assert any(r["kind"] == "llm_review" for r in rows)
    conn.close()
