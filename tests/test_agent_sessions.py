import json

from symagent.agent import loop, sessions
from symagent.db import init_db


def test_session_store_roundtrip(tmp_path):
    conn = init_db(tmp_path / "sessions.sqlite3")
    sid = sessions.create(conn, "test goal", provider="p", model="m")
    sessions.save(conn, sid, [{"role": "user", "content": "hi"}], tokens=5,
                  tool_calls=1, status="running")
    row = sessions.get(conn, sid)
    assert row["status"] == "running"
    assert row["tokens"] == 5
    assert row["messages"][0]["content"] == "hi"
    sessions.mark(conn, sid, "completed", "done")
    assert sessions.list_sessions(conn)[0]["status"] == "completed"
    conn.close()


def test_session_compaction_drops_old_tool_outputs(tmp_path):
    conn = init_db(tmp_path / "compact.sqlite3")
    sid = sessions.create(conn, "compact")
    messages = [{"role": "system", "content": "s"}]
    messages += [{"role": "tool", "content": "x" * 10000} for _ in range(10)]
    messages.append({"role": "user", "content": "recent"})
    compacted, changed = sessions.compact_messages(messages, max_chars=5000, keep_last=2)
    assert changed is True
    assert len(compacted[1]["content"]) < 1000
    assert "[compacted tool result" in compacted[1]["content"]
    assert compacted[-1]["content"] == "recent"
    sessions.save(conn, sid, messages)
    result = sessions.compact(conn, sid, max_chars=5000)
    assert result["compacted"] is True
    conn.close()


def test_run_agent_persists_and_resumes(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "agent.sqlite3")
    monkeypatch.setattr(loop, "load_config", lambda: {
        "llm": {"provider": "test", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "temperature": 0.1}
    })

    calls = {"n": 0}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, messages, tools=None, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                message = {
                    "role": "assistant", "content": "",
                    "tool_calls": [{
                        "id": "call_1", "type": "function",
                        "function": {"name": "finish",
                                     "arguments": json.dumps({"summary": "done"})},
                    }],
                }
            else:
                message = {"role": "assistant", "content": "resumed summary"}
            return {"choices": [{"message": message}],
                    "usage": {"total_tokens": 7}}

    monkeypatch.setattr(loop, "LLMClient", FakeClient)
    result = loop.run_agent(conn, "goal", max_tool_rounds=2)
    sid = result["session_id"]
    row = sessions.get(conn, sid)
    assert row["status"] == "completed"
    assert row["summary"] == "done"
    assert row["tokens"] == 7
    assert len(row["messages"]) >= 3

    resumed = loop.run_agent(conn, "continue", max_tool_rounds=1, session_id=sid)
    assert resumed["status"] == "completed"
    assert resumed["session_id"] == sid
    row = sessions.get(conn, sid)
    assert "continue" in [m.get("content") for m in row["messages"]]
    conn.close()
