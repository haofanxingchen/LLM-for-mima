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


def test_run_writes_candidates_but_never_verifies(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "extract.sqlite3")
    kb.ingest_all(conn)
    candidates = tmp_path / "candidates.yaml"
    report = tmp_path / "extract.md"
    before = conn.execute("SELECT COUNT(*) AS n FROM attacks").fetchone()["n"]
    result = kb_extract.run(
        conn,
        paper="eprint-2026-1563",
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
