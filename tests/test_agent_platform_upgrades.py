import json
import os
import time
from pathlib import Path

import pytest

from symagent import checkpoints, library, live_memory, oracle, roles
from symagent.agent import loop, sessions
from symagent.agent.llm import LLMClient, LLMError, parse_json_loose
from symagent.agent.tools import TOOL_SCHEMAS, ToolContext, execute_tool
from symagent.async_compute import AsyncComputeManager, recover_stale_jobs
from symagent.db import init_db, query_one
from symagent.sandbox import run_python_code, safe_workspace_path


ROOT = Path(__file__).resolve().parents[1]


def test_sandbox_timeout_env_and_path_guard(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_SECRET_TOKEN", "top-secret")
    result = run_python_code(
        "import os; print('hello'); print('secret=', os.environ.get('MY_SECRET_TOKEN'))",
        workspace=tmp_path, timeout=10,
    )
    assert result["ok"] is True
    assert "hello" in result["stdout"]
    assert "top-secret" not in result["stdout"]

    timed = run_python_code("import time; time.sleep(5)", workspace=tmp_path, timeout=0.3)
    assert timed["timed_out"] is True
    assert timed["status"] == "timeout"

    with pytest.raises(ValueError):
        safe_workspace_path(tmp_path, "../outside.txt")
    with pytest.raises(ValueError):
        safe_workspace_path(tmp_path, str(tmp_path / "abs.txt"))


def test_async_compute_submit_wait_timeout_cancel(tmp_path):
    conn = init_db(tmp_path / "compute.sqlite3")
    manager = AsyncComputeManager(max_workers=1)
    try:
        job = manager.submit(conn, "print(6 * 7)", timeout_seconds=10, workspace=str(tmp_path))
        done = manager.wait(conn, job["id"], timeout=10)
        assert done["status"] == "completed"
        assert done["returncode"] == 0
        assert "42" in done["stdout"]

        slow = manager.submit(conn, "import time; time.sleep(5)", timeout_seconds=0.3,
                              workspace=str(tmp_path))
        timed = manager.wait(conn, slow["id"], timeout=10)
        assert timed["status"] == "timeout"
        assert timed["timed_out"] == 1

        long_job = manager.submit(conn, "import time; time.sleep(10)", timeout_seconds=10,
                                  workspace=str(tmp_path))
        cancelled = manager.cancel(conn, long_job["id"])
        assert cancelled["ok"] is True
        finished = manager.wait(conn, long_job["id"], timeout=5)
        assert finished["status"] == "cancelled"

        jobs = manager.list(conn, limit=10)
        assert len(jobs) == 3
    finally:
        manager.shutdown(wait=True)

    conn.execute(
        "INSERT INTO compute_jobs (kind,code,status) VALUES ('python','x','running')"
    )
    conn.commit()
    assert recover_stale_jobs(conn)["running"] == 1
    conn.close()


def test_live_memory_budgets_visibility_and_archive(tmp_path):
    ws = tmp_path / "ws"
    init = live_memory.init_memory(ws)
    assert init["ok"] and "PRIMITIVES.md" in init["files"]
    status = live_memory.memory_status(ws)
    assert any(f["name"] == "PRIMITIVES.md" and f["budget_bytes"] == 4096 for f in status["files"])

    ok = live_memory.write_memory(ws, "PRIMITIVES.md", "# primitives\n", isolation_mode="standard")
    assert ok["ok"]
    with pytest.raises(live_memory.MemoryBudgetError):
        live_memory.write_memory(ws, "PRIMITIVES.md", "x" * 5000, isolation_mode="standard")

    archived = live_memory.write_memory(
        ws, "PRIMITIVES.md", "y" * 5000, isolation_mode="standard", archive_overflow=True,
    )
    assert archived["ok"] and archived["bytes"] <= 4096
    archive = live_memory.read_memory(ws, "ARCHIVE_LOG.md", "standard")
    assert archive["ok"] and "overflow archived" in archive["content"]

    assert live_memory.read_memory(ws, "PRIMITIVES.md", "clean_room")["ok"]
    assert live_memory.read_memory(ws, "SYMBOLIC_CARDS.md", "clean_room")["ok"] is False
    assert live_memory.read_memory(ws, "PRIMITIVES.md", "zero_import")["ok"] is False
    injected = live_memory.memory_injection(ws, isolation_mode="clean_room")
    assert "PRIMITIVES.md" in injected["content"]
    assert "SYMBOLIC_CARDS.md" not in injected["content"]
    unchanged = live_memory.memory_injection(
        ws, isolation_mode="clean_room", prev_hashes=injected["hashes"],
    )
    assert unchanged["content"] == "" and unchanged["changed"] == []
    live_memory.write_memory(ws, "ASSUMPTIONS.md", "# assumptions\nnew idea\n")
    incremental = live_memory.memory_injection(
        ws, isolation_mode="clean_room", prev_hashes=injected["hashes"],
    )
    assert incremental["changed"] == ["ASSUMPTIONS.md"]
    assert "new idea" in incremental["content"]


def test_roles_tool_filtering_board_and_tool_guard(tmp_path):
    clean = roles.filter_tool_schemas(TOOL_SCHEMAS, "clean_room")
    names = {s["function"]["name"] for s in clean}
    assert "read_live_memory" in names and "finish" in names
    assert "run_experiment" not in names and "search_kb" not in names
    blind = roles.filter_tool_schemas(TOOL_SCHEMAS, "zero_import")
    assert {s["function"]["name"] for s in blind} <= {
        "read_file", "write_file", "run_python", "submit_review",
        "list_skills", "load_skill", "finish",
    }
    assert roles.path_allowed("memory/PRIMITIVES.md", "clean_room")
    assert not roles.path_allowed("results/secret.md", "clean_room")
    assert roles.path_allowed("workers/check/a.py", "zero_import", worker_name="check")
    assert not roles.path_allowed("results/FINAL.md", "zero_import", worker_name="check")

    conn = init_db(tmp_path / "roles.sqlite3")
    sid = sessions.create(conn, "board", role="researcher", isolation_mode="standard")
    posted = roles.post_board(conn, "found a trail", author="alice", role="researcher",
                              session_id=sid)
    assert posted["ok"]
    assert roles.read_board(conn, session_id=sid)[-1]["body"] == "found a trail"

    ctx = ToolContext(conn=conn, workspace=tmp_path / "ws", role="clean_room",
                      isolation_mode="clean_room", worker_name="cr")
    denied = execute_tool("run_experiment", {"cipher": "present", "max_rounds": 1}, ctx)
    assert denied["ok"] is False
    ok = execute_tool("memory_status", {}, ctx)
    assert ok["ok"] is True
    conn.close()


def test_checkpoint_save_restore(tmp_path):
    conn = init_db(tmp_path / "ckpt.sqlite3")
    sid = sessions.create(conn, "checkpoint test")
    sessions.save(conn, sid, [{"role": "user", "content": "v1"}], tokens=3, tool_calls=1)
    saved = checkpoints.save_checkpoint(conn, sid, kind="manual")
    assert saved["ok"] and saved["digest"]
    sessions.save(conn, sid, [{"role": "user", "content": "v2"}], tokens=9, tool_calls=4)
    restored = checkpoints.restore_checkpoint(conn, saved["id"])
    assert restored["ok"]
    row = sessions.get(conn, sid)
    assert row["messages"][0]["content"] == "v1"
    assert row["tokens"] == 3
    listed = checkpoints.list_checkpoints(conn, session_id=sid)
    assert listed and listed[0]["id"] == saved["id"]
    conn.close()


def test_pdf_library_pages_and_card_approval_workflow(tmp_path):
    pytest.importorskip("pypdf")
    pdf = ROOT / "data" / "external" / "papers" / "simon-linear-fse2016.pdf"
    if not pdf.is_file():
        pytest.skip("sample PDF not present")
    conn = init_db(tmp_path / "library.sqlite3")
    added = library.ingest_pdf(
        conn, pdf, title="SIMON linear trail sample", authors="test",
        topic="SIMON", year=2016, data_dir=tmp_path / "data",
    )
    assert added["ok"] and not added["duplicate"]
    doc_id = added["document"]["id"]
    assert added["document"]["page_count"] > 0
    dup = library.ingest_pdf(conn, pdf, data_dir=tmp_path / "data")
    assert dup["duplicate"] is True
    hits = library.search_pages(conn, "SIMON", doc_id=doc_id, limit=5)
    assert hits and hits[0]["page"] >= 1
    read = library.read_pages(conn, doc_id, page_start=1, page_end=1)
    assert read["ok"] and "page 1" in read["text"]

    card = library.add_card(
        conn, "simon-linear-1", "SIMON linear summary", "linear trail content",
        doc_id=doc_id, topic="SIMON", pages=[1, 2],
    )
    assert card["ok"] and card["card"]["status"] == "pending"
    assert library.list_cards(conn, status="pending")[0]["card_key"] == "simon-linear-1"
    approved = library.review_card(conn, "simon-linear-1", "approved",
                                   reviewer="alice", note="checked page 1")
    assert approved["card"]["status"] == "approved"
    revised = library.add_card(conn, "simon-linear-1", "SIMON linear summary v2",
                               "updated body", doc_id=doc_id, topic="SIMON")
    assert revised["card"]["version"] == 2
    assert revised["card"]["status"] == "pending"
    history = library.card_history(conn, "simon-linear-1")
    assert [r["version"] for r in history] == [2, 1]
    assert library.search_pages(conn, "SIMON", approved_only=True, doc_id=doc_id) == []
    library.review_card(conn, "simon-linear-1", "approved", reviewer="alice")
    assert library.search_pages(conn, "SIMON", approved_only=True, doc_id=doc_id)
    conn.close()


def test_pinned_oracle_receipt_review_gate_and_archive(tmp_path):
    conn = init_db(tmp_path / "oracle.sqlite3")
    challenges = oracle.list_challenges()
    assert {c["challenge_id"] for c in challenges} >= {
        "sbox_compare_3bit", "present_impossible_3r", "toy_arx_collision",
    }
    assert all(oracle.challenge_status(c)["ok"] for c in challenges)

    witness = {
        "A": {"D": 4, "W": 4},
        "B": {"D": 4, "W": 6},
        "better": "none",
    }
    bad = oracle.verify_oracle(conn, "sbox_compare_3bit", witness)
    assert bad["status"] == "failed"
    # Compute the exact metrics for the configured boxes.
    params = oracle.get_challenge("sbox_compare_3bit")["oracle_parameters"]

    def metrics(box):
        max_d = max(sum((box[x] ^ box[x ^ a]) == b for x in range(8))
                    for a in range(1, 8) for b in range(8))
        max_w = max(abs(sum(-1 if (((x & u).bit_count() ^ (s & v).bit_count()) & 1) else 1
                            for x, s in enumerate(box)))
                    for u in range(1, 8) for v in range(1, 8))
        return {"D": max_d, "W": max_w}

    exp_a = metrics(params["A"])
    exp_b = metrics(params["B"])
    better = "none"
    if exp_a["D"] < exp_b["D"] and exp_a["W"] < exp_b["W"]:
        better = "A"
    elif exp_b["D"] < exp_a["D"] and exp_b["W"] < exp_a["W"]:
        better = "B"
    witness = {"A": exp_a, "B": exp_b, "better": better}
    passed = oracle.verify_oracle(conn, "sbox_compare_3bit", witness)
    assert passed["status"] == "passed" and passed["receipt_hash"]
    gate = oracle.gate_status(conn, "sbox_compare_3bit")
    assert gate["ok"] is False and gate["reason"] == "independent_review_missing"
    disputed = oracle.submit_review(
        conn, "sbox_compare_3bit", {"A": {"D": 0, "W": 0}}, "wrong witness",
    )
    assert disputed["ok"] is False and disputed["status"] == "disputed"
    review = oracle.submit_review(conn, "sbox_compare_3bit", witness, "recomputed DDT/Walsh")
    assert review["ok"] is True and review["status"] == "approved"
    gate = oracle.gate_status(conn, "sbox_compare_3bit")
    assert gate["ok"] is True and gate["review_id"] == review["review_id"]
    report = tmp_path / "verified.md"
    archived = oracle.archive_report(conn, "sbox_compare_3bit", str(report))
    assert archived["ok"] and report.is_file()
    assert "receipt_hash" in report.read_text(encoding="utf-8")

    # Domain-specific PRESENT impossible differential challenge.
    imp = oracle.verify_oracle(
        conn, "present_impossible_3r",
        {"input_diff": "0000000000000001", "output_diff": "0000000000000002"},
        timeout=30,
    )
    assert imp["status"] == "passed"
    conn.close()


def test_model_gateway_retry_json_repair_and_diagnostics(monkeypatch, tmp_path):
    assert parse_json_loose('```json\n{"a":1}\n```') == {"a": 1}
    assert parse_json_loose('prefix {"a": {"b": 2}} suffix') == {"a": {"b": 2}}
    with pytest.raises(LLMError):
        parse_json_loose("not json at all")

    class Resp:
        def __init__(self, status, body=None, text=None, headers=None):
            self.status_code = status
            self._body = body
            self.text = text if text is not None else json.dumps(body)
            self.headers = headers or {}

        def json(self):
            if self._body is None:
                raise ValueError("no json")
            return self._body

    class Session:
        def __init__(self, responses):
            self.responses = list(responses)
            self.calls = 0

        def post(self, url, json=None, headers=None, timeout=None):
            self.calls += 1
            item = self.responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    import requests
    session = Session([
        requests.ConnectionError("boom"),
        Resp(503, text="busy", headers={"Retry-After": "0"}),
        Resp(200, {"choices": [{"message": {"role": "assistant", "content": '```json\n{"ok": true}\n```'}}],
                   "usage": {"total_tokens": 5}}),
    ])
    client = LLMClient("http://example.invalid/v1", "key", "model",
                       max_retries=2, backoff_base=0.0, session=session)
    data = client.chat([{"role": "user", "content": "hi"}])
    assert session.calls == 3
    assert data["choices"][0]["message"]["content"]

    session_json = Session([
        Resp(200, {"choices": [{"message": {"content": '```json\n{"ok": true}\n```'}}]}),
    ])
    client_json = LLMClient("http://example.invalid/v1", "key", "model",
                            max_retries=0, session=session_json)
    assert client_json.chat_json([{"role": "user", "content": "return json"}]) == {"ok": True}

    # chat_json repair path
    session2 = Session([
        Resp(200, {"choices": [{"message": {"content": "oops not json"}}]}),
        Resp(200, {"choices": [{"message": {"content": '{"fixed": 1}'}}]}),
    ])
    client2 = LLMClient("http://example.invalid/v1", "key", "model",
                        max_retries=0, session=session2)
    assert client2.chat_json([{"role": "user", "content": "json"}]) == {"fixed": 1}
    assert session2.calls == 2

    from symagent.config import provider_diagnostics
    diag = provider_diagnostics({"provider": "test", "base_url": "http://x", "model": "m",
                                 "api_key": "secret", "api_key_env": "X"})
    assert diag["key_present"] is True
    assert "secret" not in json.dumps(diag)


def test_run_agent_role_isolation_and_checkpoint(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "agent2.sqlite3")
    monkeypatch.setattr(loop, "load_config", lambda: {
        "llm": {"provider": "test", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "temperature": 0.1}
    })
    seen = {}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, messages, tools=None, **kwargs):
            seen["tools"] = {t["function"]["name"] for t in (tools or [])}
            seen["system"] = messages[0]["content"]
            return {"choices": [{"message": {
                "role": "assistant", "content": "",
                "tool_calls": [{"id": "c1", "type": "function",
                                "function": {"name": "finish", "arguments": json.dumps({"summary": "done"})}}],
            }}], "usage": {"total_tokens": 2}}

    monkeypatch.setattr(loop, "LLMClient", FakeClient)
    result = loop.run_agent(
        conn, "check isolation", max_tool_rounds=2, role="zero_import",
        worker_name="blind-a", workspace=str(tmp_path / "ws"),
    )
    assert result["status"] == "completed"
    assert "finish" in seen["tools"] and "submit_review" in seen["tools"]
    assert "run_experiment" not in seen["tools"]
    assert "zero_import" in seen["system"]
    sid = result["session_id"]
    row = sessions.get(conn, sid)
    assert row["role"] == "zero_import" and row["isolation_mode"] == "zero_import"
    assert checkpoints.list_checkpoints(conn, session_id=sid)
    conn.close()
