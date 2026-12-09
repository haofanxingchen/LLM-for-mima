from symagent import evidence, plans
from symagent.db import init_db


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


def test_llm_plan_requires_approval_and_scaffold(tmp_path, monkeypatch):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(plans, "WORKSPACE_DIR", tmp_path / "workspace")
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
    conn.close()
