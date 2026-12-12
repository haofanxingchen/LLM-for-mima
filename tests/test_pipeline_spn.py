from symagent import kb
from symagent.db import init_db
from symagent.research import pipeline


def test_pipeline_verifies_generic_spn_twine_and_aes(tmp_path):
    conn = init_db(tmp_path / "pipeline.sqlite3")
    kb.ingest_all(conn)
    cases = [
        ("rectangle", "differential", 2),
        ("led", "linear", 1),
        ("twine", "differential", 1),
        ("aes", "differential", 2),
    ]
    for cipher, method, rounds in cases:
        exp = pipeline.run_experiment(
            conn, cipher, method=method, max_rounds=rounds, timeout=20
        )
        best = exp.get("best_result") or {}
        assert best.get("verified"), (cipher, method, exp.get("status"), best)
        assert (best.get("verification") or {}).get("ok")
    conn.close()
