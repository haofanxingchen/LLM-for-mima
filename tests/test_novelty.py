from symagent import novelty
from symagent.db import init_db
from symagent.research import pipeline


def _experiment(conn):
    exp = pipeline.create_experiment(conn, "sm4", "differential", 4, config={"timeout": 60})
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=? WHERE id=?",
        (pipeline.jdump({"rounds": 4, "probability_log2": -6.0, "active_sboxes": 1}), exp["id"]),
    )
    conn.commit()
    return exp


def test_novelty_scan_marks_hits_and_records_evidence(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    exp = _experiment(conn)

    def fake_search(query, limit=10, since=None):
        return [{
            "title": "SM4 differential cryptanalysis revisited",
            "abstract": "differential characteristic for SM4",
            "year": 2025,
            "url": "https://example.org/sm4",
            "venue": "Test",
        }]

    monkeypatch.setattr(novelty, "SOURCES", {"fake": fake_search})
    result = novelty.scan(conn, str(exp["id"]), limit=5)
    assert result["novelty_risk"] == "medium"
    assert result["novelty_gate"]["can_claim_novel"] is False
    assert result["online"]["sources_ok"] == 1
    rows = novelty.evidence.list_evidence(conn, experiment_id=exp["id"])
    assert any(r["kind"] == "novelty_scan" for r in rows)
    conn.close()


def test_manual_novelty_review_records_evidence(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    exp = _experiment(conn)
    result = novelty.record_review(conn, str(exp["id"]), "covered",
                                   "2021 clustering paper covers this", reviewer="tester")
    assert result["ok"] is True
    assert result["can_claim_novel"] is False
    rows = novelty.evidence.list_evidence(conn, experiment_id=exp["id"])
    assert any(r["kind"] == "manual_novelty_review" for r in rows)
    conn.close()


def test_novelty_scan_unknown_when_all_sources_fail(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    exp = _experiment(conn)

    def broken(*args, **kwargs):
        raise RuntimeError("network down")

    monkeypatch.setattr(novelty, "SOURCES", {"broken": broken})
    result = novelty.scan(conn, str(exp["id"]))
    assert result["novelty_risk"] == "unknown"
    assert result["novelty_gate"]["sources_ok"] == 0
    conn.close()
