from symagent import kb, scorecard
from symagent.db import init_db


def test_scorecard_builds_transparent_subscores(tmp_path):
    conn = init_db(tmp_path / "score.sqlite3")
    kb.ingest_all(conn)
    report = scorecard.build(conn, include_graph=False)
    assert report["kb"]["ciphers"] >= 10
    assert 0 <= report["scores"]["overall"] <= 100
    assert set(report["scores"]["sub_scores"]) == {"kb", "evidence", "breadth", "autonomy"}
    assert report["scores"]["kb_parts"]["vector_verified"] > 0
    markdown = scorecard.to_markdown(report)
    assert "# SymAgent 研究就绪度评分卡" in markdown
    assert "总分" in markdown
    conn.close()


def test_scorecard_includes_contract_checks(tmp_path, monkeypatch):
    import json
    from symagent import evidence
    from symagent.research import pipeline

    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "score2.sqlite3")
    kb.ingest_all(conn)
    exp = pipeline.create_experiment(conn, "sm4", "differential", 4)
    best = {"rounds": 4, "probability_log2": -6.0, "verified": True,
            "verification": {"ok": True}}
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=?, benchmark_json=? WHERE id=?",
        (json.dumps(best), json.dumps({"verdict": "within_benchmark"}), exp["id"]),
    )
    conn.commit()
    evidence.record_evidence(conn, "experiment_bundle", {"ok": True}, experiment_id=exp["id"])
    report = scorecard.build(conn, include_graph=False)
    assert report["experiments"]["completed"] == 1
    assert report["experiments"]["with_bundle"] == 1
    assert report["experiments"]["with_verification"] == 1
    assert report["experiments"]["contract_checks"][0]["experiment_id"] == exp["id"]
    conn.close()
