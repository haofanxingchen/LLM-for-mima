import pytest

from symagent import literature


def test_source_selection_and_require_filter():
    assert literature._selected_sources("both") == ["eprint", "github"]
    assert "openalex" in literature._selected_sources("all")
    assert "dblp" not in literature._selected_sources("all")
    assert literature._selected_sources("openalex,crossref") == ["openalex", "crossref"]

    entries = [
        {"title": "Differential Cryptanalysis of PRESENT", "abstract": "..."},
        {"title": "A paper that uses the word present", "abstract": "..."},
    ]
    kept = literature._filter_require(entries, ["PRESENT"])
    assert len(kept) == 1
    assert kept[0]["title"].startswith("Differential")


def test_openalex_abstract_reconstruction():
    inverted = {"Differential": [0], "cryptanalysis": [1], "of": [2], "PRESENT": [3]}
    assert literature._openalex_abstract(inverted) == "Differential cryptanalysis of PRESENT"


def test_crypto_domain_filter():
    assert literature._looks_crypto({"title": "Differential Cryptanalysis of PRESENT"})
    assert not literature._looks_crypto(
        {"title": "Flutter speed estimation using presented differential quadrature method"}
    )


def test_since_filter():
    entries = [{"year": 2024}, {"year": 2025}, {"year": 2026}, {"year": None}]
    assert [e["year"] for e in literature._filter_since(entries, "2025-01-01")] == [2025, 2026]
    assert [e["year"] for e in literature._filter_until(entries, "2025-12-31")] == [2024, 2025]


def test_query_relevance_drops_single_generic_word():
    entries = [
        {"title": "Differential Cryptanalysis of PRESENT", "abstract": ""},
        {"title": "Cryptanalysis and Improvements on Graph-based Authentication", "abstract": ""},
    ]
    kept = literature._query_relevance(entries, "PRESENT differential cryptanalysis")
    assert len(kept) == 1
    assert "PRESENT" in kept[0]["title"]


def test_append_drafts_dry_run_does_not_write(tmp_path, monkeypatch):
    monkeypatch.setattr(literature, "LIT_DIR", tmp_path)
    path = tmp_path / "inbox.yaml"
    entry = literature._api_entry("openalex", title="Differential Cryptanalysis of PRESENT", year=2026)
    added = literature._append_drafts(path, [entry], dry_run=True)
    assert added == 1
    assert not path.exists()


def test_remove_paper(tmp_path, monkeypatch):
    monkeypatch.setattr(literature, "LIT_DIR", tmp_path)
    monkeypatch.setattr(literature, "USER_PATH", tmp_path / "user.yaml")
    monkeypatch.setattr(literature, "INBOX_PATH", tmp_path / "inbox.yaml")
    monkeypatch.setattr(literature, "GITHUB_PATH", tmp_path / "github.yaml")
    entry = literature.add_paper(title="Removable Paper", year=2026)
    removed = literature.remove_paper(entry["slug"])
    assert removed["slug"] == entry["slug"]
    assert literature._load_papers(tmp_path / "user.yaml") == []


def test_promote_draft_moves_to_user_file(tmp_path, monkeypatch):
    monkeypatch.setattr(literature, "LIT_DIR", tmp_path)
    monkeypatch.setattr(literature, "USER_PATH", tmp_path / "user.yaml")
    monkeypatch.setattr(literature, "INBOX_PATH", tmp_path / "inbox.yaml")
    monkeypatch.setattr(literature, "GITHUB_PATH", tmp_path / "github.yaml")

    draft = {
        "slug": "eprint-2099-0001",
        "title": "Draft Paper",
        "authors": "A. Author",
        "year": 2099,
        "venue": "ePrint 2099/0001",
        "category": "inbox",
        "subcategory": "unclassified",
        "abstract": "draft abstract",
        "url": "https://example.org/draft",
        "file_path": None,
        "tags": ["eprint", "inbox"],
        "status": "draft",
        "notes": "draft",
    }
    literature._write_papers(tmp_path / "inbox.yaml", [draft])

    promoted = literature.promote_paper("eprint-2099-0001", category="1.1", subcategory="A")
    assert promoted["slug"] == "eprint-2099-0001"
    assert promoted["category"] == "1.1"
    assert promoted["status"] == "indexed"
    assert literature._load_papers(tmp_path / "inbox.yaml") == []
    assert len(literature._load_papers(tmp_path / "user.yaml")) == 1


def test_add_paper_and_dedupe(tmp_path, monkeypatch):
    monkeypatch.setattr(literature, "LIT_DIR", tmp_path)
    monkeypatch.setattr(literature, "USER_PATH", tmp_path / "user.yaml")

    entry = literature.add_paper(
        title="A Test Paper",
        authors="Alice, Bob",
        year=2026,
        venue="ePrint 2026/0001",
        url="https://example.org/paper",
        tags=["test", "differential"],
    )
    assert entry["slug"].startswith("user-2026-")
    assert (tmp_path / "user.yaml").exists()

    with pytest.raises(ValueError):
        literature.add_paper(title="A Test Paper", year=2026)

    with pytest.raises(ValueError):
        literature.add_paper(title="Another Paper", url="https://example.org/paper")


def test_prune_draft_duplicates_keeps_unique_drafts(tmp_path, monkeypatch):
    monkeypatch.setattr(literature, "LIT_DIR", tmp_path)
    monkeypatch.setattr(literature, "USER_PATH", tmp_path / "user.yaml")
    monkeypatch.setattr(literature, "INBOX_PATH", tmp_path / "inbox.yaml")
    monkeypatch.setattr(literature, "GITHUB_PATH", tmp_path / "github.yaml")

    literature.add_paper(title="Authoritative Paper", year=2024, url="https://example.org/a")
    literature._write_papers(
        tmp_path / "inbox.yaml",
        [
            {"slug": "draft-a", "title": "Authoritative Paper", "year": 2024, "url": ""},
            {"slug": "draft-b", "title": "Unique Draft", "year": 2025, "url": "https://example.org/b"},
        ],
    )
    report = literature.prune_draft_duplicates()
    assert report["removed"] == 1
    assert report["removed_slugs"] == ["draft-a"]
    kept = literature._load_papers(tmp_path / "inbox.yaml")
    assert [p["slug"] for p in kept] == ["draft-b"]


def test_paper_enrichment_is_dry_run_then_writes_overrides(tmp_path, monkeypatch):
    from symagent.db import init_db

    conn = init_db(tmp_path / "enrich.sqlite3")
    conn.execute(
        "INSERT INTO papers (slug,title,year,category,status) VALUES (?,?,?,?,?)",
        ("paper-1", "Exact Title", 2024, "1.1", "seed"),
    )
    conn.commit()
    enrichment = tmp_path / "enrichment.yaml"
    monkeypatch.setattr(literature, "ENRICHMENT_PATH", enrichment)
    monkeypatch.setattr(
        literature,
        "search_crossref",
        lambda title, limit=5: [{
            "title": "Exact Title",
            "url": "https://doi.org/10.1/example",
            "abstract": "abstract text",
            "authors": "A. Author",
            "venue": "Venue",
        }],
    )
    dry = literature.enrich_from_crossref(conn=conn, limit=5, dry_run=True)
    assert dry["updated"] == 1
    assert not enrichment.exists()
    applied = literature.enrich_from_crossref(conn=conn, limit=5, dry_run=False)
    assert applied["updated"] == 1
    assert enrichment.exists()
    import yaml

    data = yaml.safe_load(enrichment.read_text(encoding="utf-8"))
    assert data["overrides"][0]["slug"] == "paper-1"
    assert data["overrides"][0]["url"] == "https://doi.org/10.1/example"
    conn.close()


def test_backfill_uses_full_source_set_and_window(tmp_path, monkeypatch):
    captured = {}

    def fake_auto_update(**kwargs):
        captured.update(kwargs)
        return {"added": {}, "errors": []}

    monkeypatch.setattr(literature, "auto_update", fake_auto_update)
    report = literature.backfill(start_year=2024, end_year=2025, dry_run=True)
    assert "dblp" in captured["sources"]
    assert captured["since"] == "2024-01-01"
    assert captured["until"] == "2025-12-31"
    assert captured["dry_run"] is True
    assert report["backfill"] == {"start_year": 2024, "end_year": 2025}
