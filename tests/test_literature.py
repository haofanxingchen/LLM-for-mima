import pytest

from symagent import literature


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
