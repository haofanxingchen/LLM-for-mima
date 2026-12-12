from symagent import discovery, kb
from symagent.db import init_db
from symagent.research import pipeline


def _conn(tmp_path):
    conn = init_db(tmp_path / "structural.sqlite3")
    kb.ingest_all(conn)
    return conn


def test_pipeline_keeps_model_verification_for_new_structural_models(tmp_path):
    conn = _conn(tmp_path)
    exp = pipeline.run_experiment(
        conn, "gimli", method="differential", max_rounds=1, timeout=30,
    )
    best = exp["best_result"]
    assert exp["status"] == "completed"
    assert best["verified"] is True
    assert best.get("model_boundary")


def test_discovery_stops_at_model_boundary_without_overclaiming(tmp_path):
    conn = _conn(tmp_path)
    result = discovery.run(
        conn, "gimli", method="differential", max_rounds=1, timeout=30,
        samples=100,
    )
    assert result["ok"] is True
    assert result["stage"] == "model_only"
    assert result["verdict"] == "model_verified_only"
    assert result["model_boundary"]
