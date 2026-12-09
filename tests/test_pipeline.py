from symagent.db import init_db
from symagent.research import pipeline


def test_repair_stale_experiments_marks_abandoned(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    exp = pipeline.create_experiment(conn, "present", "differential", 4)
    conn.execute(
        "UPDATE experiments SET started_at='2020-01-01T00:00:00+00:00' WHERE id=?",
        (exp["id"],),
    )
    conn.commit()
    result = pipeline.repair_stale_experiments(conn, minutes=30)
    assert result["repaired"] == 1
    row = pipeline.get_experiment(conn, str(exp["id"]))
    assert row["status"] == "abandoned"
    conn.close()
