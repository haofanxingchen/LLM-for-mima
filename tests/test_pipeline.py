from symagent import evidence
from symagent.db import init_db
from symagent.research import pipeline
from symagent.research.report import summary_markdown


def test_experiment_slugs_are_unique_within_same_second(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    first = pipeline.create_experiment(conn, "present", "differential", 1)
    second = pipeline.create_experiment(conn, "present", "differential", 1)
    assert first["slug"] != second["slug"]
    conn.close()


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


def test_summary_markdown_is_generated():
    markdown = summary_markdown([
        {"cipher": "present", "method": "linear-hull", "experiments": 3,
         "best_rounds": 5, "probability_log2": -8.0, "lower_bound_log2": -15.68,
         "active_sboxes": 6, "experiment_id": 23, "experiment_slug": "present-linear-hull"},
    ], "2026-12-09")
    assert "# 实验最佳结果汇总" in markdown
    assert "| present | linear-hull | 3 | 5 |" in markdown
    assert "#23" in markdown


def test_evidence_signature_detects_payload_tamper(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    eid = evidence.record_evidence(conn, "note", {"ok": True}, path=None)
    row = evidence.get_evidence(conn, eid)
    assert row["signature"]
    assert evidence.verify_signature(row)["status"] == "ok"
    conn.execute("UPDATE evidence SET payload_json='{}' WHERE id=?", (eid,))
    conn.commit()
    row = evidence.get_evidence(conn, eid)
    assert evidence.verify_signature(row)["status"] == "mismatch"
    conn.close()


def test_comparison_experiment_records_failure_modes(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(pipeline, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(pipeline, "run_search", lambda *args, **kwargs: {
        "status": "optimal", "probability_log2": -4.0,
        "active_sboxes": 2, "solve_seconds": 0.1,
    })
    exp = pipeline.run_comparison(
        conn, "present", max_rounds=2, engines=["sat", "cpsat"], timeout=5,
    )
    assert exp["status"] == "completed"
    assert exp["best_result"]["all_agree"] is True
    assert exp["best_result"]["rows"]
    assert exp["report_path"]
    rows = evidence.list_evidence(conn, experiment_id=exp["id"])
    assert any(r["kind"] == "experiment_bundle" for r in rows)
    conn.close()


def test_experiment_evidence_includes_seed_and_budget(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    exp = pipeline.create_experiment(
        conn, "gift", "sample", 3,
        config={"seed": 7, "samples": 100, "timeout": 5},
    )
    conn.execute("UPDATE experiments SET status='completed' WHERE id=?", (exp["id"],))
    conn.commit()
    row = pipeline.get_experiment(conn, str(exp["id"]))
    eid = evidence.record_experiment_evidence(conn, row)
    ev = evidence.get_evidence(conn, eid)
    payload = evidence.json.loads(ev["payload_json"])
    assert payload["config_summary"]["seed"] == 7
    assert payload["config_summary"]["samples"] == 100
    conn.close()


def test_evidence_manifest_export(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    path = tmp_path / "artifact.txt"
    path.write_text("evidence", encoding="utf-8")
    evidence.record_evidence(conn, "note", {"ok": True}, path=str(path))
    out = tmp_path / "manifest.json"
    manifest = evidence.export_manifest(conn, path=str(out), limit=10)
    assert manifest["count"] == 1
    assert out.exists()
    assert manifest["verification_counts"]["ok"] == 1
    assert manifest["sha256"]
    conn.close()


def test_reproduction_check_records_matching_evidence(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    original = pipeline.create_experiment(conn, "present", "linear-hull", 4)
    best = {"rounds": 4, "probability_log2": -6.0, "log2_lower_bound": -11.9,
            "gap_log2": 0.08, "trail_count": 3}
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=? WHERE id=?",
        (pipeline.jdump(best), original["id"]),
    )
    conn.commit()
    replay = pipeline.create_experiment(conn, "present", "linear-hull", 4)
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=? WHERE id=?",
        (pipeline.jdump(dict(best)), replay["id"]),
    )
    conn.commit()
    monkeypatch.setattr(
        pipeline, "replay_experiment",
        lambda conn, ident: pipeline.get_experiment(conn, str(replay["id"])),
    )
    result = pipeline.reproduction_check(conn, str(original["id"]))
    assert result["ok"] is True
    assert result["mismatches"] == []
    rows = evidence.list_evidence(conn, experiment_id=original["id"])
    assert any(r["kind"] == "reproduction_check" for r in rows)
    conn.close()
