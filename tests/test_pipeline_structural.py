from symagent import discovery, kb
from symagent.db import init_db, query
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


def test_vector_experiment_records_run_and_metric_rows(tmp_path):
    conn = _conn(tmp_path)
    exp = pipeline.run_vector_experiment(conn, "aes")
    runs = query(conn, "SELECT * FROM runs WHERE experiment_id=?", (exp["id"],))
    assert len(runs) == 1
    metrics = {
        r["metric"] for r in query(
            conn, "SELECT metric FROM results WHERE experiment_id=?", (exp["id"],)
        )
    }
    assert {"vectors", "passed", "failed", "skipped"} <= metrics
    assert pipeline.backfill_vector_runs(conn) == 0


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
