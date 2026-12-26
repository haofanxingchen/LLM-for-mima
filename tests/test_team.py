import json

from symagent import kb, team
from symagent.db import init_db, query


def _seed(conn):
    conn.execute("INSERT INTO experiments (slug,name,cipher_slug,method,status) VALUES ('e1','e1','present','differential','completed')")
    conn.execute("INSERT INTO experiments (slug,name,cipher_slug,method,status) VALUES ('e2','e2','gift','linear','failed')")
    conn.commit()


def test_team_run_with_fake_agent_writes_checkpoint_and_blackboard(monkeypatch, tmp_path):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    monkeypatch.setattr(team, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "team.sqlite3")
    _seed(conn)
    monkeypatch.setattr(team, "load_config", lambda: {"llm": {"api_key": "k", "model": "m"}})

    seen = []

    def fake_run_agent(conn, prompt, **kwargs):
        seen.append(kwargs)
        role = kwargs["role"]
        return {"status": "completed", "summary": f"summary from {role}", "session_id": 100 + len(seen)}

    monkeypatch.setattr(team.loop_lib, "run_agent", fake_run_agent)
    result = team.run(conn, "analyze PRESENT differential", ["scout", "theorist", "steward"],
                      cipher="present", method="differential", max_tool_rounds=3)
    assert result["status"] == "completed"
    assert [s["role"] for s in result["state"]["steps"]] == ["scout", "theorist", "steward"]
    assert all(s["status"] == "completed" for s in result["state"]["steps"])
    assert seen[0]["role"] == "scout" and seen[0]["isolation"] == "standard"
    blackboard = (tmp_path / "data" / "team_runs" / result["slug"] / "blackboard.md").read_text(encoding="utf-8")
    assert "summary from scout" in blackboard and "summary from steward" in blackboard
    runs = team.list_runs(conn)
    assert runs and runs[0]["status"] == "completed"
    # resume on a completed run does not re-invoke agents
    before = len(seen)
    again = team.run_existing(conn, result["id"], resume=True)
    assert again["status"] == "completed"
    assert len(seen) == before
    conn.close()


def test_team_pauses_on_failed_step_and_resumes(monkeypatch, tmp_path):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    monkeypatch.setattr(team, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "team2.sqlite3")
    _seed(conn)
    monkeypatch.setattr(team, "load_config", lambda: {"llm": {"api_key": "k", "model": "m"}})
    call_count = {"n": 0}

    def fake_run_agent(conn, prompt, **kwargs):
        call_count["n"] += 1
        role = kwargs["role"]
        if role == "theorist" and call_count["n"] == 2:
            return {"status": "budget_exceeded", "summary": "cut by budget", "session_id": 77}
        return {"status": "completed", "summary": f"ok {role}", "session_id": 50 + call_count["n"]}

    monkeypatch.setattr(team.loop_lib, "run_agent", fake_run_agent)
    paused = team.run(conn, "goal", ["scout", "theorist", "verifier"])
    assert paused["status"] == "paused"
    steps = paused["state"]["steps"]
    assert steps[0]["status"] == "completed" and steps[1]["status"] == "budget_exceeded", steps
    resumed = team.run_existing(conn, paused["id"], resume=True)
    assert resumed["status"] == "completed"
    roles_done = [s["role"] for s in resumed["state"]["steps"] if s["status"] == "completed"]
    assert "scout" in roles_done and "verifier" in roles_done
    conn.close()


def test_team_accepts_max_rounds_handoff_without_pausing(monkeypatch, tmp_path):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    monkeypatch.setattr(team, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "team4.sqlite3")
    monkeypatch.setattr(team, "load_config", lambda: {"llm": {"api_key": "k", "model": "m"}})

    def fake_run_agent(conn, prompt, **kwargs):
        role = kwargs["role"]
        status = "max_rounds" if role == "scout" else "completed"
        return {"status": status, "summary": f"handoff {role}", "session_id": 9}

    monkeypatch.setattr(team.loop_lib, "run_agent", fake_run_agent)
    result = team.run(conn, "goal", ["scout", "steward"])
    assert result["status"] == "completed"
    assert [s["status"] for s in result["state"]["steps"]] == ["max_rounds", "completed"]
    assert "handoff scout" in result["summary"] or "handoff steward" in result["summary"]
    # completed/max_rounds steps are not re-run on resume
    again = team.run_existing(conn, result["id"], resume=True)
    assert again["status"] == "completed" and len(again["state"]["steps"]) == 2
    conn.close()


def test_team_without_llm_pauses_with_message(monkeypatch, tmp_path):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    monkeypatch.setattr(team, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "team3.sqlite3")
    monkeypatch.setattr(team, "load_config", lambda: {"llm": {"api_key": "", "model": ""}})
    result = team.run(conn, "goal", ["scout"])
    assert result["status"] == "paused"
    assert "LLM not configured" in result["error"]
    conn.close()
