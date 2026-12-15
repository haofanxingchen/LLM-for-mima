from symagent import evidence, plans
from symagent.db import init_db
from symagent.research import pipeline


def test_create_plan_and_evidence(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    plan = plans.create_plan(
        conn,
        "Test plan",
        {"type": "needs_model", "model_to_build": "toy model"},
        source="test",
    )
    loaded = plans.get_plan(conn, str(plan["id"]))
    assert loaded is not None
    assert loaded["kind"] == "needs_model"
    assert loaded["spec"]["type"] == "needs_model"

    eid = evidence.record_evidence(conn, "note", payload={"ok": True}, plan_id=plan["id"])
    rows = evidence.list_evidence(conn, plan_id=plan["id"])
    assert len(rows) == 1
    assert rows[0]["id"] == eid
    conn.close()


def test_campaign_plan_requires_approval(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    plan = plans.create_plan(conn, "Campaign plan",
                             {"type": "research", "cipher": "simon",
                              "max_rounds": 1, "timeout": 5},
                             source="campaign")
    result = plans.run_plan(conn, str(plan["id"]))
    assert result["status"] == "needs_approval"
    conn.close()


def test_llm_plan_requires_approval_and_scaffold(tmp_path, monkeypatch):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(plans, "WORKSPACE_DIR", tmp_path / "workspace")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    plan = plans.create_plan(
        conn,
        "Needs model",
        {"type": "needs_model", "model_to_build": "toy"},
        source="llm",
    )
    result = plans.run_plan(conn, str(plan["id"]))
    assert result["ok"] is False
    assert result["status"] == "needs_approval"

    plans.approve_plan(conn, str(plan["id"]))
    scaffold = plans.scaffold_plan(conn, str(plan["id"]))
    assert scaffold["ok"] is True
    assert (tmp_path / "workspace" / "plans" / plan["slug"] / "model.py").exists()
    assert scaffold["run_plan_id"]
    child = plans.get_plan(conn, str(scaffold["run_plan_id"]))
    assert child is not None
    assert child["kind"] == "workspace_script"
    conn.close()


def test_workspace_script_plan_records_evidence(tmp_path, monkeypatch):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(plans, "WORKSPACE_DIR", tmp_path / "workspace")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    (tmp_path / "workspace").mkdir()
    script = tmp_path / "workspace" / "ok.py"
    script.write_text(
        "import json\n"
        "print(json.dumps({'ok': True, 'result': {'x': 1}, 'verification': {'ok': True}}))\n",
        encoding="utf-8",
    )
    plan = plans.create_plan(
        conn,
        "Workspace script",
        {"type": "workspace_script", "path": "ok.py", "timeout": 10},
        source="human",
    )
    result = plans.run_plan(conn, str(plan["id"]), timeout=10)
    assert result["ok"] is True
    assert result["status"] == "done"
    assert result["result"]["parsed"]["result"]["x"] == 1
    rows = evidence.list_evidence(conn, plan_id=plan["id"])
    assert len(rows) == 1
    assert rows[0]["kind"] == "workspace_script"
    conn.close()


def test_create_gap_plans_is_idempotent(tmp_path, monkeypatch):
    from symagent import graph

    monkeypatch.setattr(
        graph, "gaps",
        lambda conn, cipher=None: {
            "items": [{"cipher": "clefia", "missing_methods": ["linear", "integral"]}]
        },
    )
    conn = init_db(tmp_path / "gap-plans.sqlite3")
    created = plans.create_gap_plans(conn, limit=3)
    assert len(created) == 1
    assert created[0]["cipher"] == "clefia"
    assert created[0]["method"] == "linear"
    assert plans.create_gap_plans(conn, limit=3) == []
    conn.close()


def test_merge_timeout_caps_spec_timeout():
    assert plans._merge_timeout({"timeout": 600}, 60) == 60
    assert plans._merge_timeout({"timeout": 20}, 60) == 20
    assert plans._merge_timeout({}, 60) == 60


def test_validate_plan_spec_rejects_impossible_combinations():
    assert plans.validate_plan_spec(
        {"type": "hull", "cipher": "present", "rounds": 4, "method": "linear"}
    )["method"] == "linear"
    assert plans.validate_plan_spec(
        {"type": "linear_hull", "cipher": "gift", "rounds": 5, "method": "linear-hull"}
    )["method"] == "linear"
    assert plans.validate_plan_spec(
        {"type": "hull", "cipher": "gift", "rounds": 5, "method": "differential-hull"}
    )["method"] == "differential"
    assert plans.validate_plan_spec(
        {"type": "research", "cipher": "clefia", "method": "differential", "max_rounds": 2}
    )["cipher"] == "clefia"
    for spec in (
        {"type": "research", "cipher": "aes", "max_rounds": 4},
        {"type": "research", "cipher": "present", "max_rounds": 0},
        {"type": "research", "cipher": "gift", "method": "linear",
         "kind": "hull-lower-bound", "max_rounds": 5},
        {"type": "research", "cipher": "gift", "method": "linear",
         "claim_type": "hull-lower-bound", "max_rounds": 5},
        {"type": "hull", "cipher": "present", "rounds": 9},
        {"type": "sample", "cipher": "present", "rounds": 4,
         "input_diff": "00", "output_diff": "00"},
        {"type": "workspace_script"},
        {"type": "made_up"},
    ):
        try:
            plans.validate_plan_spec(spec)
        except ValueError:
            pass
        else:
            raise AssertionError(f"spec should be rejected: {spec}")


def test_evidence_verify_detects_changed_file(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    path = tmp_path / "artifact.txt"
    path.write_text("one", encoding="utf-8")
    eid = evidence.record_evidence(conn, "artifact", {"ok": True}, path=str(path))
    assert evidence.verify_evidence(conn, eid)["status"] == "ok"
    path.write_text("two", encoding="utf-8")
    assert evidence.verify_evidence(conn, eid)["status"] == "mismatch"
    path.unlink()
    assert evidence.verify_evidence(conn, eid)["status"] == "missing"
    conn.close()


def test_generated_code_guard_blocks_secret_reads():
    safe = "import json\n\ndef run():\n    return {'ok': True}\n"
    assert plans._generated_code_safe(safe) is True
    assert plans._generated_code_safe("open('.env').read()\n") is False
    assert plans._generated_code_safe("from pathlib import Path\nPath('.env').read_text()\n") is False
    assert plans._generated_code_safe("import os\nprint(os.environ)\n") is False
    assert plans._generated_code_safe("import os\nprint(os.getenv('X'))\n") is False
    assert "forbidden API: open" in plans._generated_code_issue("open('x')\n")
    assert "forbidden import: subprocess" in plans._generated_code_issue("import subprocess\n")


def test_plan_run_marks_partial_experiment_partial(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    plan = plans.create_plan(
        conn,
        "Partial research",
        {"type": "research", "cipher": "sm4", "method": "differential",
         "max_rounds": 8, "timeout": 60},
        source="human",
    )
    exp = pipeline.create_experiment(conn, "sm4", "differential", 8)

    def fake_run(conn, *args, **kwargs):
        return {"id": exp["id"], "slug": exp["slug"], "status": "partial",
                "best_result": {"rounds": 4, "probability_log2": -6.0}}

    monkeypatch.setattr(pipeline, "run_experiment", fake_run)
    result = plans.run_plan(conn, str(plan["id"]))
    assert result["ok"] is False
    assert result["status"] == "partial"
    assert plans.get_plan(conn, str(plan["id"]))["status"] == "partial"
    conn.close()


def test_fill_plan_requires_llm_approval(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    plan = plans.create_plan(conn, "LLM plan", {"type": "needs_model", "model_to_build": "x"},
                             source="llm")
    result = plans.fill_plan(conn, str(plan["id"]))
    assert result["ok"] is False
    assert result["error"] == "needs_approval"
    conn.close()


def test_workspace_script_requires_boolean_contract(tmp_path, monkeypatch):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(plans, "WORKSPACE_DIR", tmp_path / "workspace")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    (tmp_path / "workspace").mkdir()
    script = tmp_path / "workspace" / "bad_contract.py"
    script.write_text(
        "import json\n"
        "print(json.dumps({'ok': 'true', 'result': {}, 'verification': {'ok': 'true'}}))\n",
        encoding="utf-8",
    )
    plan = plans.create_plan(
        conn,
        "Bad contract",
        {"type": "workspace_script", "path": "bad_contract.py", "timeout": 10},
        source="human",
    )
    result = plans.run_plan(conn, str(plan["id"]), timeout=10)
    assert result["ok"] is False
    assert result["result"]["contract_ok"] is False
    conn.close()


def test_workspace_child_syncs_parent_status(tmp_path, monkeypatch):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(plans, "WORKSPACE_DIR", tmp_path / "workspace")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    parent = plans.create_plan(conn, "Parent model", {"type": "needs_model", "model_to_build": "toy"},
                               source="human")
    plans.approve_plan(conn, str(parent["id"]))
    scaffold = plans.scaffold_plan(conn, str(parent["id"]))
    child = plans.get_plan(conn, str(scaffold["run_plan_id"]))
    script = tmp_path / "workspace" / child["spec"]["path"]
    script.write_text(
        "import json\n"
        "print(json.dumps({'ok': True, 'result': {}, 'verification': {'ok': True}}))\n",
        encoding="utf-8",
    )
    result = plans.run_plan(conn, str(child["id"]))
    assert result["ok"] is True
    assert plans.get_plan(conn, str(parent["id"]))["status"] == "done"
    conn.close()


def test_plan_run_hull_respects_linear_method(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    plan = plans.create_plan(
        conn,
        "Linear hull",
        {"type": "hull", "cipher": "present", "rounds": 4, "max_trails": 3,
         "method": "linear", "timeout": 5},
        source="human",
    )
    captured = {}
    fake = pipeline.create_experiment(conn, "present", "linear-hull", 4,
                                      config={"test": True})

    def fake_run_hull(conn, cipher_slug, method="differential", rounds=4,
                      max_trails=4, timeout=60.0, workers=8, config_extra=None,
                      plan_id=None, same_weight=False, endpoint_attempts=1):
        captured.update({"method": method, "rounds": rounds, "max_trails": max_trails})
        return {"id": fake["id"], "slug": fake["slug"], "status": "completed",
                "best_result": {"rounds": rounds, "probability_log2": -8.0}}

    monkeypatch.setattr(pipeline, "run_hull_experiment", fake_run_hull)
    result = plans.run_plan(conn, str(plan["id"]))
    assert result["ok"] is True
    assert captured == {"method": "linear", "rounds": 4, "max_trails": 3}
    conn.close()


def test_run_approved_drains_only_approved_plans(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    approved = plans.create_plan(conn, "Approved", {"type": "needs_model", "model_to_build": "x"},
                                 source="human")
    plans.approve_plan(conn, str(approved["id"]))
    plans.create_plan(conn, "Proposed", {"type": "needs_model", "model_to_build": "x"},
                      source="llm")
    called = []
    monkeypatch.setattr(plans, "run_plan", lambda conn, ident, timeout=60: (
        called.append(ident) or {"ok": True, "status": "done"}))
    result = plans.run_approved(conn, limit=5)
    assert result["ran"] == 1
    assert called == [str(approved["id"])]
    conn.close()


def test_plan_fill_executes_generated_model(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(plans, "WORKSPACE_DIR", tmp_path / "workspace")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(plans, "load_config", lambda: {
        "llm": {"provider": "fake", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 1000}
    })
    generated = (
        "import json\n"
        "def run():\n"
        "    return {'ok': True, 'result': {'x': 1}}\n"
        "def self_check(result):\n"
        "    return {'ok': result['result']['x'] == 1}\n"
        "if __name__ == '__main__':\n"
        "    r = run(); r['verification'] = self_check(r); print(json.dumps(r))\n"
    )

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            return {"choices": [{"message": {"content": generated}}],
                    "usage": {"total_tokens": 20}}

    monkeypatch.setattr(plans, "LLMClient", FakeClient)
    plan = plans.create_plan(conn, "Fill me", {"type": "needs_model", "model_to_build": "toy"},
                             source="llm")
    plans.approve_plan(conn, str(plan["id"]))
    result = plans.fill_plan(conn, str(plan["id"]), run=True, attempts=1)
    assert result["ok"] is True
    assert result["run"]["ok"] is True
    assert result["run"]["result"]["parsed"]["result"]["x"] == 1
    conn.close()


def test_sample_plan_records_experiment_and_evidence(monkeypatch, tmp_path):
    from symagent.analysis import gpu_gift

    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(pipeline, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    plan = plans.create_plan(
        conn,
        "Sample plan",
        {"type": "sample", "cipher": "gift", "rounds": 3,
         "input_diff": "0000000000000010", "output_diff": "0000000000000010",
         "samples": 64},
        source="human",
    )
    monkeypatch.setattr(gpu_gift, "estimate", lambda *a, **k: {
        "cipher": "gift", "rounds": 3, "input_diff": "0000000000000010",
        "output_diff": "0000000000000010", "samples": 64, "matches": 1,
        "probability": 0.015625, "probability_log2": -6.0, "device": "cpu",
    })
    result = plans.run_plan(conn, str(plan["id"]))
    assert result["ok"] is True
    assert result["result"]["status"] == "completed"
    rows = evidence.list_evidence(conn, plan_id=plan["id"])
    assert any(r["kind"] == "experiment_bundle" for r in rows)
    conn.close()


def test_replay_hull_uses_stored_config(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    original = pipeline.create_experiment(
        conn, "present", "linear-hull", 5, objective="weight",
        config={"timeout": 42, "max_trails": 3, "workers": 2},
    )
    captured = {}

    def fake_run_hull(conn, cipher_slug, method="differential", rounds=4,
                      max_trails=4, timeout=60.0, workers=8, config_extra=None):
        captured.update({
            "cipher_slug": cipher_slug, "method": method, "rounds": rounds,
            "max_trails": max_trails, "timeout": timeout, "workers": workers,
            "config_extra": config_extra,
        })
        return {"id": 99, "slug": "replayed", "status": "completed", "best_result": {}}

    monkeypatch.setattr(pipeline, "run_hull_experiment", fake_run_hull)
    result = pipeline.replay_experiment(conn, str(original["id"]))
    assert result["id"] == 99
    assert captured["method"] == "linear"
    assert captured["rounds"] == 5
    assert captured["timeout"] == 42
    assert captured["config_extra"]["replay_of"] == original["id"]
    conn.close()
