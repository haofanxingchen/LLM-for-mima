import json

from symagent.agent import loop, sessions
from symagent.agent.tools import ToolContext, execute_tool
from symagent.db import init_db, query


def _fake_llm_config(monkeypatch):
    monkeypatch.setattr(loop, "load_config", lambda: {
        "llm": {"provider": "test", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "temperature": 0.1}
    })


def test_repeated_tool_call_is_intercepted(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "guard.sqlite3")
    _fake_llm_config(monkeypatch)

    calls = {"n": 0}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, messages, tools=None, **kwargs):
            calls["n"] += 1
            if calls["n"] <= 3:
                message = {
                    "role": "assistant", "content": "",
                    "tool_calls": [{
                        "id": f"call_{calls['n']}", "type": "function",
                        "function": {"name": "get_capabilities", "arguments": "{}"},
                    }],
                }
            else:
                message = {
                    "role": "assistant", "content": "",
                    "tool_calls": [{
                        "id": "call_finish", "type": "function",
                        "function": {"name": "finish", "arguments": json.dumps({"summary": "done"})},
                    }],
                }
            return {"choices": [{"message": message}], "usage": {"total_tokens": 3}}

    monkeypatch.setattr(loop, "LLMClient", FakeClient)
    result = loop.run_agent(conn, "loop test", max_tool_rounds=6)
    assert result["status"] == "completed"
    tool_messages = [m for m in result["messages"] if m.get("role") == "tool"]
    guarded = [m for m in tool_messages if "loop_guard" in str(m.get("content"))]
    assert guarded, "third identical call must be intercepted"
    events = query(conn, "SELECT * FROM events WHERE role='agent_loop_guard'")
    assert events
    conn.close()


def test_role_tool_boundary_and_isolation(monkeypatch, tmp_path):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    conn = init_db(tmp_path / "role.sqlite3")
    ctx = ToolContext(conn=conn, workspace=tmp_path / "ws", role="critic", isolation="standard")
    denied = execute_tool("run_python", {"code": "print(1)"}, ctx)
    assert denied["ok"] is False and "not allowed" in denied["result"]
    ctx2 = ToolContext(conn=conn, workspace=tmp_path / "ws", role="verifier", isolation="clean_room")
    denied_ctx = execute_tool("get_research_context", {"cipher": "present"}, ctx2)
    assert denied_ctx["ok"] is False
    memory = execute_tool("living_memory_read", {}, ctx2)
    assert memory["ok"] is True
    assert "SYMBOLIC_CARDS" not in memory["result"]["files"]
    assert "PRIMITIVES" in memory["result"]["files"]
    append_denied = execute_tool("living_memory_append", {"name": "GRAVEYARD", "text": "x"}, ctx2)
    assert append_denied["ok"] is False
    skill = execute_tool("load_skill", {"name": "zero-import-verification"}, ctx2)
    assert skill["ok"] is True and "独立核查" in skill["result"]["content"]
    conn.close()


def test_deadline_blocks_tools_and_agent(monkeypatch, tmp_path):
    import time

    conn = init_db(tmp_path / "deadline.sqlite3")
    _fake_llm_config(monkeypatch)

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, messages, tools=None, **kwargs):
            return {"choices": [{"message": {
                "role": "assistant", "content": "",
                "tool_calls": [{"id": "c1", "type": "function",
                                "function": {"name": "get_capabilities", "arguments": "{}"}}],
            }}], "usage": {"total_tokens": 1}}

    monkeypatch.setattr(loop, "LLMClient", FakeClient)
    result = loop.run_agent(conn, "deadline test", max_tool_rounds=2,
                            deadline=time.monotonic() - 1)
    assert result["status"] == "deadline_exceeded"
    row = sessions.get(conn, result["session_id"])
    assert row["status"] == "deadline_exceeded"
    conn.close()
