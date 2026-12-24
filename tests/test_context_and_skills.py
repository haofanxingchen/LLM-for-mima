import json
from pathlib import Path

from symagent import context_fs, library, session_memory, skills
from symagent.agent import sessions
from symagent.agent.tools import ToolContext, execute_tool
from symagent.db import init_db, query, query_one


def test_skill_packages_validate_and_role_filter():
    rows = skills.list_skills()
    names = {r["name"] for r in rows}
    assert {"zero-import-verification", "knowledge-steward", "paradigm-shift",
            "compute-engineering", "context-librarian", "aes-cryptanalysis"} <= names
    blind = skills.list_skills(role="zero_import")
    assert "zero-import-verification" in {r["name"] for r in blind}
    assert "compute-engineering" not in {r["name"] for r in blind}
    skill = skills.get_skill("zero-import-verification", role="zero_import")
    assert skill and skill["role_allowed"] and skill["content_sha256"] and skill["revision"]
    assert "submit_review" in skill["allowed_tools"]
    assert "files" in skill and any(f["path"] == "SKILL.md" for f in skill["files"])
    found = skills.find_skills("K1 K2 K3 revocation", role="steward")
    assert any(x["name"] == "knowledge-steward" for x in found)
    bad = skills.validate_skill_text("---\nname: Bad Name\ndescription: ''\n---\nbody\n")
    assert bad["valid"] is False
    assert {e["rule"] for e in bad["errors"]} >= {"name_format", "description_required"}
    # Every packaged SKILL.md (including paper-reproduction playbooks) must pass strict validation.
    assert {
        "paper-retracing-boomerang-aes5",
        "paper-square-integral-aes4",
        "paper-cryptagraph-trail-graph",
        "paper-impossible-automation-sac2025",
        "paper-bct-boomerang-eurocrypt2018",
    } <= names
    for row in rows:
        loaded = skills.get_skill(row["name"])
        assert loaded and loaded["content_sha256"] and loaded["revision"], f"skill {row['name']} failed load"
        strict = skills.validate_skill_text(Path(row["path"]).read_text(encoding="utf-8"), strict=True)
        assert strict["valid"], f"skill {row['name']} failed strict validation: {strict}"


def test_knowledge_cards_kinds_dependencies_and_revocation(tmp_path):
    conn = init_db(tmp_path / "cards.sqlite3")
    k1 = library.add_card(conn, "k1-lemma", "Lemma", "K1 exact lemma", kind="K1", topic="PRESENT")
    assert k1["ok"] and k1["card"]["kind"] == "K1"
    k2 = library.add_card(conn, "k2-technique", "Technique", "uses lemma", kind="K2",
                          depends_on=["k1-lemma"], topic="PRESENT")
    assert k2["card"]["depends_on"] == ["k1-lemma"]
    library.add_card(conn, "k3-result", "Result", "independent", kind="K3")
    library.review_card(conn, "k1-lemma", "approved", reviewer="alice")
    library.review_card(conn, "k2-technique", "approved", reviewer="alice")
    assert [c["card_key"] for c in library.list_cards(conn, kind="K1")] == ["k1-lemma"]
    revoked = library.revoke_card(conn, "k1-lemma", "counterexample found", reviewer="steward")
    assert revoked["ok"]
    assert revoked["card"]["status"] == "revoked"
    assert "k2-technique" in revoked["affected"]
    row = query_one(conn, "SELECT status, review_note FROM knowledge_cards WHERE card_key='k2-technique'")
    assert row["status"] == "needs_recheck"
    assert "revoked" in row["review_note"]
    k3 = library.get_card(conn, "k3-result")
    assert k3["status"] == "pending"
    history = library.card_history(conn, "k1-lemma")
    assert history[0]["status"] == "revoked"
    assert history[0]["kind"] == "K1"
    conn.close()


def test_document_ingestion_formats_and_sections(tmp_path):
    conn = init_db(tmp_path / "docs.sqlite3")
    md = tmp_path / "notes.md"
    md.write_text("# PRESENT notes\n\n" + "\n\n## section\n\n" + ("text " * 500), encoding="utf-8")
    doc = library.ingest_document(conn, md, topic="PRESENT", data_dir=tmp_path / "store")
    assert doc["ok"] and doc["document"]["title"] == "PRESENT notes"
    assert doc["document"]["page_count"] >= 2
    hits = library.search_pages(conn, "PRESENT", doc_id=doc["document"]["id"])
    assert hits
    txt = tmp_path / "a.txt"
    txt.write_text("plain text document about SIMON", encoding="utf-8")
    d2 = library.ingest_document(conn, txt, data_dir=tmp_path / "store")
    assert d2["ok"] and library.search_pages(conn, "SIMON", doc_id=d2["document"]["id"])
    html = tmp_path / "a.html"
    html.write_text("<html><body><h1>GIFT</h1><p>GIFT-64 notes</p></body></html>", encoding="utf-8")
    d3 = library.ingest_document(conn, html, data_dir=tmp_path / "store")
    assert d3["ok"] and library.search_pages(conn, "GIFT-64", doc_id=d3["document"]["id"])
    conn.close()


def test_context_fs_layers_listing_find_and_traces(tmp_path):
    conn = init_db(tmp_path / "ctx.sqlite3")
    from symagent import kb
    kb.ingest_all(conn)
    # directory tree and sidecars
    root = context_fs.list_dir(conn, "")
    assert root["ok"] and {c["name"] for c in root["children"]} >= {"resources", "memories", "skills"}
    ciphers = context_fs.list_dir(conn, "symagent://resources/ciphers", limit=5)
    assert ciphers["ok"] and len(ciphers["children"]) == 5
    assert all(c["l0"] for c in ciphers["children"])
    stat = context_fs.stat(conn, "symagent://resources/ciphers/present")
    assert stat["ok"] and stat["kind"] == "cipher"
    l0 = context_fs.read(conn, "symagent://resources/ciphers/present", level=0)
    l1 = context_fs.read(conn, "symagent://resources/ciphers/present", level=1)
    l2 = context_fs.read(conn, "symagent://resources/ciphers/present", level=2)
    assert l0["ok"] and len(l0["content"]) <= 256
    assert len(l1["content"]) <= 4000 and len(l2["content"]) > len(l1["content"])
    tree = context_fs.tree(conn, "symagent://", depth=2, limit=50)
    assert tree["ok"] and tree["children"]

    # skill resource
    skill = context_fs.read(conn, "symagent://skills/zero-import-verification", level=1)
    assert skill["ok"] and "Independent" in (skill.get("content") or "")

    # search + trace
    result = context_fs.find(conn, "PRESENT differential", target_uri="symagent://resources/ciphers", limit=5)
    assert result["ok"] and result["results"]
    assert all("symagent://resources/ciphers/" in r["uri"] for r in result["results"])
    assert result["results"][0]["level"] in (0, 1, 2)
    traces = context_fs.list_traces(conn, limit=5)
    assert traces and traces[0]["query"] == "PRESENT differential"
    assert traces[0]["result_count"] == len(result["results"])
    skill_hits = context_fs.find(conn, "independent verification", target_uri="symagent://skills", limit=5)
    assert any("zero-import-verification" in r["uri"] for r in skill_hits["results"])

    # PDF/card entries appear in context fs
    ctxdoc = tmp_path / "ctxdoc.md"
    ctxdoc.write_text("# Context doc\n\nPRESENT context section.\n", encoding="utf-8")
    pdf = library.ingest_document(conn, ctxdoc, title="Context doc",
                                  topic="test", data_dir=tmp_path / "store")
    doc_id = pdf["document"]["id"]
    pdf_uri = f"symagent://resources/pdf/{doc_id}"
    assert context_fs.read(conn, pdf_uri, level=0)["ok"]
    library.add_card(conn, "card-ctx", "Context card", "body text", doc_id=doc_id, kind="K2")
    card_read = context_fs.read(conn, "symagent://resources/cards/card-ctx", level=2)
    assert card_read["ok"] and "card-ctx" in card_read["content"]

    # tools enforce context fs
    ctx = ToolContext(conn=conn, workspace=tmp_path / "ws", role="researcher")
    tool = execute_tool("context_find", {"query": "PRESENT", "limit": 3}, ctx)
    assert tool["ok"] and tool["result"]["results"]
    skill_tool = execute_tool("load_skill", {"name": "context-librarian"}, ctx)
    assert skill_tool["ok"] and skill_tool["result"]["name"] == "context-librarian"
    conn.close()


def test_session_commit_archive_and_memory_extraction(tmp_path):
    conn = init_db(tmp_path / "sessions.sqlite3")
    from symagent import kb
    kb.ingest_all(conn)
    sid = sessions.create(conn, "analyze PRESENT differential", role="researcher",
                          isolation_mode="standard")
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "analyze PRESENT differential"},
        {"role": "assistant", "content": "", "tool_calls": [{
            "id": "c1", "type": "function",
            "function": {"name": "run_experiment",
                         "arguments": json.dumps({"cipher": "present", "method": "differential", "max_rounds": 4})},
        }]},
        {"role": "tool", "tool_call_id": "c1", "content": json.dumps({
            "ok": True, "result": {"id": 999, "status": "completed",
                                   "best_result": {"rounds": 4, "probability_log2": -20.0}},
        })},
        {"role": "assistant", "content": "", "tool_calls": [{
            "id": "c2", "type": "function",
            "function": {"name": "finish", "arguments": json.dumps({"summary": "Found 4-round PRESENT differential trail."})},
        }]},
        {"role": "tool", "tool_call_id": "c2", "content": json.dumps(
            {"ok": True, "result": {"finished": True, "summary": "Found 4-round PRESENT differential trail."}})},
    ]
    sessions.save(conn, sid, messages, tokens=12, tool_calls=2, status="completed", summary="done", finish=True)
    result = session_memory.commit_session(conn, sid, reason="test")
    assert result["ok"] and result["status"] == "completed"
    archive = Path(result["archive_dir"])
    for name in ("messages.jsonl", "overview.md", "abstract.md", "memory_diff.json", "meta.json", ".done"):
        assert (archive / name).exists(), name
    diff = json.loads((archive / "memory_diff.json").read_text(encoding="utf-8"))
    assert diff["summary"]["total_adds"] >= 2
    rows = query(conn, "SELECT kind,title,source_kind,source_id FROM research_memory WHERE source_kind='agent_session'")
    assert len(rows) >= 2
    assert any("outcome" in r["title"] for r in rows)
    assert any("experiment #999" in r["title"] for r in rows)
    second = session_memory.commit_session(conn, sid, reason="again")
    assert second["archive_no"] == 2
    assert second["memory_diff"]["summary"]["total_adds"] == 0
    assert second["memory_diff"]["summary"]["total_skipped"] >= 2
    assert query(conn, "SELECT COUNT(*) n FROM research_memory WHERE source_kind='agent_session'")[0]["n"] == len(rows)
    conn.close()
