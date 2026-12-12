import json

from symagent import kb, literature, literature_auto
from symagent.db import init_db


def test_gap_plan_is_bounded_and_explained(tmp_path):
    conn = init_db(tmp_path / "lit.sqlite3")
    kb.ingest_all(conn)
    plan = literature_auto.gap_plan(conn, max_queries=5, since="2024-01-01")
    assert 1 <= len(plan["queries"]) <= 5
    for item in plan["queries"]:
        assert item["query"]
        assert item["reason"]
        assert isinstance(item["priority"], int)
    conn.close()


def test_classify_entry_a_to_k_rules():
    cases = [
        ("Integral Cryptanalysis of TWINE", "1.1", "E"),
        ("Boomerang Attack on AES", "1.1", "D"),
        ("Preimage Attack on SHA-3", "1.2", "J"),
        ("Collision Attack on SHA-256", "1.2", "H"),
        ("Differential-Linear Cryptanalysis of ChaCha", "1.1", "C"),
        ("AES key recovery with MILP", "1.1", "F"),
        ("LLM agents for automated cryptanalysis", "4", "K"),
    ]
    for title, category, subcategory in cases:
        result = literature_auto.classify_entry({"title": title, "abstract": ""})
        assert (result["category"], result["subcategory"]) == (category, subcategory), title
        assert 0.0 <= result["confidence"] <= 1.0


def test_promote_drafts_moves_high_confidence(tmp_path, monkeypatch):
    monkeypatch.setattr(literature, "LIT_DIR", tmp_path)
    monkeypatch.setattr(literature, "INBOX_PATH", tmp_path / "inbox.yaml")
    monkeypatch.setattr(literature, "GITHUB_PATH", tmp_path / "github.yaml")

    literature._write_papers(tmp_path / "inbox.yaml", [
        {
            "slug": "eprint-2099-0001",
            "title": "Integral Cryptanalysis of TWINE",
            "authors": "A. Author",
            "year": 2026,
            "venue": "ePrint 2099/0001",
            "abstract": "A new integral distinguisher.",
            "url": "https://example.org/integral",
            "category": "inbox",
            "subcategory": "unclassified",
            "status": "draft",
            "tags": ["eprint"],
        },
        {
            "slug": "eprint-2099-0002",
            "title": "Flutter speed estimation using differential quadrature",
            "year": 2026,
            "url": "https://example.org/not-crypto",
            "category": "inbox",
            "subcategory": "unclassified",
            "status": "draft",
        },
    ])
    report = literature_auto.promote_drafts(dry_run=False, min_confidence=0.55)
    assert report["promoted"] == 1
    auto = literature._load_papers(tmp_path / "auto.yaml")
    assert len(auto) == 1
    assert auto[0]["category"] == "1.1"
    assert auto[0]["subcategory"] == "E"
    assert auto[0]["status"] == "auto"
    assert "auto-classified" in auto[0]["tags"]
    assert len(literature._load_papers(tmp_path / "inbox.yaml")) == 1


def test_auto_cycle_with_mocked_sources(tmp_path, monkeypatch):
    conn = init_db(tmp_path / "cycle.sqlite3")
    kb.ingest_all(conn)
    monkeypatch.setattr(literature, "LIT_DIR", tmp_path / "lit")
    monkeypatch.setattr(literature, "INBOX_PATH", tmp_path / "lit" / "inbox.yaml")
    monkeypatch.setattr(literature, "GITHUB_PATH", tmp_path / "lit" / "github.yaml")
    monkeypatch.setattr(literature_auto, "DATA_DIR", tmp_path / "data")

    def fake_update(**kwargs):
        literature._write_papers(literature.INBOX_PATH, [{
            "slug": "eprint-2099-0100",
            "title": "Impossible Differential Cryptanalysis of LBlock",
            "year": 2026,
            "url": "https://example.org/lblock",
            "category": "inbox",
            "subcategory": "unclassified",
            "status": "draft",
        }])
        return {"added": {"openalex": 1}, "errors": [], "queries": kwargs.get("queries")}

    monkeypatch.setattr(literature, "auto_update", fake_update)
    called = {}

    def fake_ingest(conn):
        called["ingest"] = True
        return {"papers": 1}

    monkeypatch.setattr(kb, "ingest_all", fake_ingest)

    report = literature_auto.auto_cycle(
        conn, queries=["LBlock impossible differential"], sources="openalex",
        limit=1, since="2024-01-01", ingest=True,
    )
    assert report["update"]["added"]["openalex"] == 1
    assert report["promotion"]["promoted"] == 1
    assert called.get("ingest")
    assert (tmp_path / "data" / "literature_auto" / "last.json").exists()
    saved = json.loads((tmp_path / "data" / "literature_auto" / "last.json").read_text(encoding="utf-8"))
    assert saved["promotion"]["promoted"] == 1
    conn.close()
