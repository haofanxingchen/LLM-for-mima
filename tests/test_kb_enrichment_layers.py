import yaml

from symagent import kb
from symagent.db import init_db


def test_enrichment_layers_merge_longest_abstract_and_classification_override(tmp_path, monkeypatch):
    lit = tmp_path / "literature"
    lit.mkdir()
    (lit / "index.yaml").write_text(
        yaml.safe_dump({"papers": [{
            "slug": "p1", "title": "Layer Test Paper", "year": 2020,
            "category": "benchmark-source", "subcategory": None,
            "abstract": "short", "url": "",
        }]}, allow_unicode=True),
        encoding="utf-8",
    )
    (lit / "enrichment.yaml").write_text(
        yaml.safe_dump({"overrides": [{"slug": "p1", "abstract": "A" * 120}]}, allow_unicode=True),
        encoding="utf-8",
    )
    (lit / "eprint-abstracts.yaml").write_text(
        yaml.safe_dump({"overrides": [{"slug": "p1", "abstract": "B" * 60}]}, allow_unicode=True),
        encoding="utf-8",
    )
    (lit / "arxiv-enrichment.yaml").write_text(
        yaml.safe_dump({"overrides": [{"slug": "p1", "authors": "A. Author", "year": 2021}]}, allow_unicode=True),
        encoding="utf-8",
    )
    (lit / "url-fixes.yaml").write_text(
        yaml.safe_dump({"overrides": [{"slug": "p1", "url": "https://example.org/p1"}]}, allow_unicode=True),
        encoding="utf-8",
    )
    (lit / "classification.yaml").write_text(
        yaml.safe_dump({"overrides": [{
            "slug": "p1", "category": "1.1", "subcategory": "H", "basis": "attack_type=collision", "confidence": "high",
        }]}, allow_unicode=True),
        encoding="utf-8",
    )
    monkeypatch.setattr(kb, "KB_DIR", tmp_path)
    conn = init_db(tmp_path / "kb.sqlite3")
    count = kb.ingest_literature(conn)
    assert count == 1
    row = dict(conn.execute("SELECT * FROM papers WHERE slug='p1'").fetchone())
    # longest abstract wins across layers (A*120 > B*60 > "short")
    assert row["abstract"] == "A" * 120
    # classification layer overrides source subcategory/category even if non-empty
    assert row["subcategory"] == "H"
    assert row["category"] == "1.1"
    # url-fixes fills the missing URL; arxiv-enrichment fills authors/year only when missing
    assert row["url"] == "https://example.org/p1"
    assert row["year"] == 2020  # existing year wins
    conn.close()
