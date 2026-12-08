import pytest

from symagent import literature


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
