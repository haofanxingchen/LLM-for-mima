from symagent import kb
from symagent.db import init_db
from symagent.research import pipeline


def test_vector_experiment_is_recorded(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "vector.sqlite3")
    kb.ingest_all(conn)
    exp = pipeline.run_vector_experiment(conn, "present")
    assert exp["method"] == "vector-verify"
    assert exp["status"] == "completed"
    assert exp["report_path"]
    assert exp["best_result"]["passed"] >= 1
    conn.close()
