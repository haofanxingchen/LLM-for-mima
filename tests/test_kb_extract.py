from symagent import evidence, kb, kb_extract
from symagent.db import init_db


def test_validate_record_accepts_qualified_candidate():
    result = kb_extract.validate_record(
        {
            "cipher_slug": "aes",
            "attack_type": "linear",
            "distinguisher_rounds": 4,
            "quote": "a linear distinguisher for 4-round AES",
            "confidence": 0.6,
        },
        {"aes": ["AES", "aes"]},
    )
    assert result["ok"] is True
    assert result["record"]["verified"] is False
    assert result["record"]["rounds_broken"] is None
    assert result["record"]["distinguisher_rounds"] == 4


def test_validate_record_rejects_unknown_cipher_and_missing_quote():
    result = kb_extract.validate_record(
        {"cipher_slug": "nope", "attack_type": "linear", "rounds_broken": 3},
        {"aes": ["AES", "aes"]},
    )
    assert result["ok"] is False
    assert any("unknown cipher_slug" in error for error in result["errors"])
    assert any("quote is required" in error for error in result["errors"])


def test_heuristic_extract_requires_cipher_and_round_in_same_sentence():
    paper = {
        "slug": "demo",
        "title": "Demo",
        "year": 2026,
        "abstract": (
            "We study DES and AES. Notably, the construction gives a linear distinguisher "
            "for 4-round AES. This is not a 5-round attack on DES."
        ),
    }
    records = kb_extract.heuristic_extract(paper, {"aes": ["AES", "aes"], "des": ["DES", "des"]})
    assert len(records) == 1
    assert records[0]["cipher_slug"] == "aes"
    assert records[0]["distinguisher_rounds"] == 4
    assert "4-round AES" in records[0]["quote"]


def test_review_promote_appends_unverified_record(tmp_path):
    candidates = tmp_path / "candidates.yaml"
    promoted = tmp_path / "promoted.yaml"
    kb_extract.append_candidates([
        {
            "cipher_slug": "aes", "attack_type": "linear", "distinguisher_rounds": 4,
            "rounds_broken": None, "source_slug": "demo", "year": 2026,
            "quote": "4-round AES linear distinguisher", "confidence": 0.35,
        },
    ], path=candidates)
    candidate_id = kb_extract.list_candidates(path=candidates)[0]["id"]
    result = kb_extract.review_candidate(
        candidate_id, "promote", note="checked abstract",
        path=candidates, promoted_path=promoted,
    )
    assert result["candidate"]["review_status"] == "promoted"
    doc = promoted.read_text(encoding="utf-8")
    assert "verified: false" in doc
    assert "review note: checked abstract" in doc
    assert kb_extract.list_candidates(path=candidates, status="promoted")
    import pytest

    with pytest.raises(ValueError):
        kb_extract.review_candidate(candidate_id, "promote", path=candidates,
                                    promoted_path=promoted)


def test_review_reject_hides_from_pending(tmp_path):
    candidates = tmp_path / "candidates.yaml"
    kb_extract.append_candidates([
        {"cipher_slug": "aes", "attack_type": "linear", "rounds_broken": 3,
         "source_slug": "demo", "quote": "x", "confidence": 0.3},
    ], path=candidates)
    candidate_id = kb_extract.list_candidates(path=candidates)[0]["id"]
    result = kb_extract.review_candidate(candidate_id, "reject", note="not an attack",
                                          path=candidates,
                                          promoted_path=tmp_path / "promoted.yaml")
    assert result["candidate"]["review_status"] == "rejected"
    assert kb_extract.list_candidates(path=candidates, status="pending") == []


def test_duplicate_against_attacks_is_marked_not_promoted(tmp_path):
    from symagent.db import init_db
    from symagent import kb

    conn = init_db(tmp_path / "dup.sqlite3")
    kb.ingest_all(conn)
    record = {
        "cipher_slug": "sha3", "variant": "SHAKE128", "attack_type": "collision",
        "rounds_broken": 6, "distinguisher_rounds": None,
    }
    duplicate = kb_extract.find_duplicate(conn, record)
    assert duplicate is not None
    assert duplicate["verified"] == 1

    candidates = tmp_path / "candidates.yaml"
    kb_extract.append_candidates([{**record, "source_slug": "eprint-2026-2107",
                                   "quote": "q", "confidence": 0.9}], path=candidates)
    result = kb_extract.annotate_duplicates(conn, path=candidates)
    assert result["duplicate"] == 1
    row = kb_extract.list_candidates(path=candidates)[0]
    assert row["review_status"] == "duplicate"
    assert row["duplicate_of"] == duplicate["id"]
    import pytest

    with pytest.raises(ValueError):
        kb_extract.review_candidate(row["id"], "promote", path=candidates,
                                    promoted_path=tmp_path / "promoted.yaml")
    conn.close()


def test_run_writes_candidates_but_never_verifies(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "extract.sqlite3")
    kb.ingest_all(conn)
    conn.execute(
        "INSERT INTO papers (slug,title,year,abstract,status) VALUES (?,?,?,?,?)",
        ("test-led", "Test LED distinguisher", 2026,
         "Notably, it enables a differential distinguisher for 4-round LED. "
         "This sentence is only a unit-test fixture and not a paper claim.", "test"),
    )
    conn.commit()
    candidates = tmp_path / "candidates.yaml"
    report = tmp_path / "extract.md"
    before = conn.execute("SELECT COUNT(*) AS n FROM attacks").fetchone()["n"]
    result = kb_extract.run(
        conn,
        paper="test-led",
        mode="heuristic",
        apply=True,
        out=str(report),
        candidates_path=str(candidates),
    )
    assert result["ok"] is True
    assert result["records"]
    assert candidates.exists()
    assert report.exists()
    rows = kb_extract.list_candidates(path=candidates, status="pending")
    assert rows
    assert all(row["verified"] is False for row in rows)
    # Candidates are not ingested into the attacks table.
    assert conn.execute("SELECT COUNT(*) AS n FROM attacks").fetchone()["n"] == before
    conn.close()
