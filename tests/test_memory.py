import json

from symagent import memory
from symagent.db import init_db
from symagent.research import pipeline


def _completed(conn, cipher="sm4", method="differential", rounds=4, prob=-6.0):
    exp = pipeline.create_experiment(conn, cipher, method, rounds)
    best = {
        "rounds": rounds,
        "probability_log2": prob,
        "active_sboxes": 1,
        "verified": True,
        "verification": {"ok": True},
    }
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=?, benchmark_json=? WHERE id=?",
        (json.dumps(best), json.dumps({"verdict": "within_benchmark", "best_known_rounds": 23}), exp["id"]),
    )
    conn.commit()
    return exp


def test_sync_experiments_creates_result_memory(tmp_path):
    conn = init_db(tmp_path / "memory.sqlite3")
    exp = _completed(conn)
    result = memory.sync_experiments(conn)
    assert result["upserted"] == 1
    rows = memory.list_memory(conn, cipher="sm4")
    assert rows
    item = rows[0]
    assert item["kind"] == "result"
    assert item["source_kind"] == "experiment"
    assert item["source_id"] == str(exp["id"])
    assert "2^(-6.0)" in item["title"]
    assert "复现/基线" in item["body"]
    conn.close()


def test_sync_is_idempotent_and_retires_old_kind(tmp_path):
    conn = init_db(tmp_path / "memory2.sqlite3")
    exp = pipeline.create_experiment(conn, "sm4", "differential", 4)
    conn.execute("UPDATE experiments SET status='partial' WHERE id=?", (exp["id"],))
    conn.commit()
    memory.sync_experiments(conn)
    assert memory.list_memory(conn, cipher="sm4")[0]["kind"] == "lesson"

    best = {"rounds": 4, "probability_log2": -6.0, "verified": True,
            "verification": {"ok": True}}
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=? WHERE id=?",
        (json.dumps(best), exp["id"]),
    )
    conn.commit()
    memory.sync_experiments(conn)
    active = memory.list_memory(conn, cipher="sm4")
    assert len(active) == 1
    assert active[0]["kind"] == "result"
    conn.close()


def test_relevant_prefers_cipher_and_method(tmp_path):
    conn = init_db(tmp_path / "memory3.sqlite3")
    memory.add(conn, "lesson", "SM4 timeout lesson", "increase budget",
               cipher_slug="sm4", method="differential", confidence=0.8)
    memory.add(conn, "lesson", "PRESENT lesson", "use cpsat",
               cipher_slug="present", method="differential", confidence=0.9)
    memory.add(conn, "decision", "campaign decision", "stop", confidence=0.5)
    rows = memory.relevant(conn, "sm4", "differential", limit=2)
    assert rows[0]["title"] == "SM4 timeout lesson"
    assert any(row["title"] == "campaign decision" for row in rows)
    conn.close()


def test_retire_hides_memory(tmp_path):
    conn = init_db(tmp_path / "memory4.sqlite3")
    item = memory.add(conn, "lesson", "temporary lesson", "x")
    memory.retire(conn, item["id"], "obsolete")
    assert memory.list_memory(conn, cipher=None) == []
    conn.close()


def test_sync_records_recovered_key_and_model_boundary(tmp_path):
    conn = init_db(tmp_path / "memory5.sqlite3")
    exp = pipeline.create_experiment(conn, "aes", "integral", 4)
    best = {
        "rounds": 4, "total_rounds": 10, "verified": True,
        "verification": {"ok": True},
        "recovered_key_hex": "00112233445566778899aabbccddeeff",
        "last_round_key_hex": "ffeeddccbbaa99887766554433221100",
        "data_log2": 9.585, "time_log2": 21.585,
        "model_boundary": "4-round reduced AES-128; not full 10-round AES",
    }
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=?, benchmark_json=? WHERE id=?",
        (json.dumps(best), json.dumps({"verdict": "within_benchmark", "best_known_rounds": 4}), exp["id"]),
    )
    conn.commit()
    memory.sync_experiments(conn)
    rows = memory.list_memory(conn, cipher="aes", method="integral")
    assert len(rows) == 1
    item = rows[0]
    assert item["kind"] == "result"
    assert "密钥已恢复" in item["title"]
    assert "00112233445566778899aabbccddeeff" in item["body"]
    assert "4-round reduced AES-128" in item["body"]
    conn.close()
