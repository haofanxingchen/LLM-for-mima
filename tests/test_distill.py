import hashlib
import json

from symagent import distill, kb, library
from symagent.db import init_db, query


def _setup(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_LIBRARY_DIR", str(tmp_path / "library"))
    conn = init_db(tmp_path / "distill.sqlite3")
    kb.ingest_all(conn)
    # add full text + approved card for one paper so export mixes evidence levels
    src = tmp_path / "present.md"
    src.write_text(
        "PRESENT is a 31-round SPN block cipher with a 4-bit S-box.\n\n"
        "The best differential characteristic covers 5 rounds with probability 2^-20.\n",
        encoding="utf-8",
    )
    paper = library.add_file(conn, src, paper_slug="bogdanov2007present", title="PRESENT design notes", year=2007)
    card = library.add_card(conn, paper["paper_id"], "PRESENT 5-round differential",
                            "5-round differential characteristic with probability 2^-20.", pages="1",
                            created_by="agent:steward")
    library.review_card(conn, card["id"], approve=True, reviewer="tester")
    return conn


def test_select_is_balanced_and_scores_evidence(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch)
    report = distill.select(conn, limit=24, per_category=2)
    assert report["ok"] and report["selected_count"] == 24
    cats = report["by_category"]
    assert set(cats).issubset(set(distill.A_TO_K))
    assert all(cats.get(c, 0) >= 2 for c in distill.A_TO_K)
    present = next((i for i in report["items"] if i["slug"] == "bogdanov2007present"), None)
    assert present is not None
    assert present["evidence_level"] == "fulltext"
    assert present["approved_cards"] == 1
    assert present["score"] >= 4
    # require_library only keeps archived papers
    lib_only = distill.select(conn, limit=10, require_library=True)
    assert all(item["library_paper_id"] for item in lib_only["items"])
    conn.close()


def _method_output(evidence_level="abstract"):
    return {
        "method_family": "differential", "problem": "p", "assumptions": ["a"],
        "key_technique": "k", "complexity": {"data": None, "time": None, "memory": None},
        "best_result": "b", "applicability": "a", "limitations": "l", "pitfalls": [],
        "verification_recipe": [], "evidence_level": evidence_level, "uncertainties": [],
    }


def test_verify_outputs_schema_conflicts_and_forbidden_claims(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch)
    row = query(
        conn,
        "SELECT a.source_slug, a.cipher_slug, a.attack_type, a.variant, a.rounds_broken "
        "FROM attacks a WHERE a.verified=1 AND a.rounds_broken IS NOT NULL "
        "AND a.source_slug IN (SELECT slug FROM papers) ORDER BY a.id LIMIT 1",
    )[0]
    slug = str(row["source_slug"])
    out = tmp_path / "vpack"
    distill.export(conn, out, slugs=[slug], include_fulltext=False)
    tasks = [json.loads(line) for line in (out / "tasks.jsonl").read_text(encoding="utf-8").splitlines()]
    refs = [json.loads(line) for line in (out / "verification_refs.jsonl").read_text(encoding="utf-8").splitlines()]

    # 1) clean pass: method card with the task's own evidence level
    t_method = next(t for t in tasks if t["task_type"] == "method_card")
    task_level = t_method.get("evidence_level") or "metadata"
    good = tmp_path / "good.jsonl"
    good.write_text(json.dumps({"id": t_method["id"], "output": _method_output(task_level)}, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    rep = distill.verify_outputs(good, pack_dir=out)
    assert rep["ok"] is True and rep["counts"]["passed"] == 1
    assert distill.markdown_verification(rep)

    # 2) warnings only (strict makes them fail): evidence overclaim + forbidden wording
    t_claim = next(t for t in tasks if t["task_type"] == "claim_boundary_critic")
    mixed = tmp_path / "warn.jsonl"
    lines = [
        {"id": t_method["id"], "output": _method_output("fulltext")},  # overclaim if task is abstract-level
        {"id": t_claim["id"], "output": {
            "can_claim": ["本工作首次攻破全轮并证明最优"], "cannot_claim": [], "needed_evidence": [],
            "platform_gaps": [],
        }},
    ]
    mixed.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n", encoding="utf-8")
    rep_warn = distill.verify_outputs(mixed, pack_dir=out)
    codes = {i["code"] for i in rep_warn["issues"]}
    assert "forbidden_claim" in codes
    assert rep_warn["counts"]["failed"] == 0  # warnings are not errors in non-strict mode
    rep_strict = distill.verify_outputs(mixed, pack_dir=out, strict=True)
    assert rep_strict["ok"] is False

    # 3) errors: verified=true in extracted record, unknown task, wrong schema
    t_attack = next(t for t in tasks if t["task_type"] == "attack_record_extraction" and t["paper_slug"] == slug)
    bad_rec = {
        "cipher_slug": row["cipher_slug"],
        "attack_type": row["attack_type"],
        "variant": row["variant"],
        "verified": True,
        "rounds_broken": row["rounds_broken"],
        "notes": "x",
    }
    bad = tmp_path / "bad.jsonl"
    bad.write_text("\n".join([
        json.dumps({"id": t_attack["id"], "output": {"records": [bad_rec], "quotes": ["p.1"]}}, ensure_ascii=False),
        json.dumps({"id": "no-such-task", "output": {}}, ensure_ascii=False),
    ]) + "\n", encoding="utf-8")
    rep_bad = distill.verify_outputs(bad, pack_dir=out)
    assert rep_bad["ok"] is False
    bad_codes = {i["code"] for i in rep_bad["issues"]}
    assert "verified_not_allowed" in bad_codes and "unknown_task" in bad_codes
    conn.close()


def test_export_writes_manifest_tasks_and_fulltext(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch)
    out = tmp_path / "pack"
    res = distill.export(conn, out, slugs=["bogdanov2007present", "biham1990differential"],
                         include_fulltext=True, chunk_chars=800)
    assert res["ok"]
    for name in ("papers.jsonl", "tasks.jsonl", "verification_refs.jsonl", "dataset_card.md", "manifest.json"):
        assert (out / name).is_file(), name
    papers = [json.loads(line) for line in (out / "papers.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(papers) == 2
    present = next(p for p in papers if p["slug"] == "bogdanov2007present")
    assert present["evidence_level"] == "fulltext"
    assert present["fulltext_chunks"] and "PRESENT" in present["fulltext_chunks"][0]["text"]
    assert present["library"]["cards"][0]["status"] == "approved"
    tasks = [json.loads(line) for line in (out / "tasks.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(tasks) == 6
    task_types = {t["task_type"] for t in tasks}
    assert {"method_card", "attack_record_extraction", "claim_boundary_critic"} == task_types
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["stats"]["papers"] == 2 and manifest["stats"]["chunks"] >= 1
    for name, meta in manifest["files"].items():
        digest = hashlib.sha256((out / name).read_bytes()).hexdigest()
        assert digest == meta["sha256"], name
    conn.close()
