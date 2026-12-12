from symagent import kb
from symagent.db import init_db


def test_ingest_and_query(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    stats = kb.ingest_all(conn)
    assert stats["ciphers"] >= 10
    assert stats["papers"] >= 20
    assert stats["tasks"] >= 20

    present = kb.get_cipher(conn, "present")
    assert present is not None
    assert present["block_bits"] == 64
    assert any(tv["ciphertext_hex"] == "5579c1387b228445" for tv in present["test_vectors"])
    assert any(c["kind"] == "sbox" for c in present["components"])

    found = kb.search(conn, "PRESENT")
    assert found["ciphers"]
    assert found["papers"]


def test_search_prefers_obvious_cipher_anchor(tmp_path):
    conn = init_db(tmp_path / "anchor.sqlite3")
    kb.ingest_all(conn)
    result = kb.search(conn, "SM4 线性", limit=5)
    assert result["ciphers"]
    assert result["ciphers"][0]["slug"] == "sm4"
    assert "SM4 linear" in kb._query_variants("SM4 线性")
    conn.close()


def test_short_chinese_query_falls_back_and_returns_results(tmp_path):
    conn = init_db(tmp_path / "short.sqlite3")
    kb.ingest_all(conn)
    result = kb.search(conn, "差分", limit=5)
    assert result["papers"] or result["methods"]
    conn.close()


def test_chinese_query_expands_to_english_canonical_term(tmp_path):
    conn = init_db(tmp_path / "search.sqlite3")
    kb.ingest_all(conn)
    result = kb.search(conn, "差分", limit=5)
    assert result["papers"]
    assert any("differential" in str(row.get("title", "")).lower() for row in result["papers"])
    conn.close()


def test_stats(tmp_path):
    conn = init_db(tmp_path / "test2.sqlite3")
    kb.ingest_all(conn)
    s = kb.stats(conn)
    assert s["ciphers"] > 0
    assert s["papers"] > 0
    assert s["tasks"] > 0


def test_enrichment_overrides_missing_metadata(tmp_path, monkeypatch):
    import yaml

    lit = tmp_path / "literature"
    lit.mkdir(parents=True)
    (lit / "papers.yaml").write_text(
        yaml.safe_dump(
            {"papers": [
                {"slug": "p1", "title": "Paper One", "year": 2024,
                 "category": "1.1", "subcategory": "A", "status": "seed"},
            ]},
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    (lit / "enrichment.yaml").write_text(
        yaml.safe_dump(
            {"overrides": [
                {"slug": "p1", "url": "https://example.org/p1",
                 "abstract": "filled abstract", "authors": "A. Author"},
            ]},
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(kb, "KB_DIR", tmp_path)
    conn = init_db(tmp_path / "enrich.sqlite3")
    kb.ingest_all(conn)
    row = conn.execute("SELECT url,abstract,authors FROM papers WHERE slug='p1'").fetchone()
    assert row["url"] == "https://example.org/p1"
    assert row["abstract"] == "filled abstract"
    assert row["authors"] == "A. Author"
    conn.close()


def test_alias_merges_paper_and_remaps_attack(tmp_path, monkeypatch):
    import yaml

    lit = tmp_path / "literature"
    lit.mkdir(parents=True)
    (lit / "papers.yaml").write_text(
        yaml.safe_dump(
            {"papers": [
                {"slug": "canonical", "title": "Same Paper", "year": 2024,
                 "category": "1.1", "subcategory": "A", "status": "indexed"},
                {"slug": "alias", "title": "Same Paper", "year": 2024,
                 "url": "https://example.org/paper", "status": "indexed"},
            ]},
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    (lit / "aliases.yaml").write_text(
        yaml.safe_dump({"aliases": {"alias": "canonical"}}, allow_unicode=True),
        encoding="utf-8",
    )
    bench = tmp_path / "benchmarks"
    bench.mkdir()
    (bench / "attacks.yaml").write_text(
        yaml.safe_dump(
            {"attacks": [
                {"cipher_slug": "present", "variant": "PRESENT-80",
                 "attack_type": "differential", "rounds_broken": 2,
                 "source_slug": "alias"},
            ]},
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(kb, "KB_DIR", tmp_path)
    conn = init_db(tmp_path / "alias.sqlite3")
    kb.ingest_all(conn)
    papers = conn.execute("SELECT slug,url FROM papers ORDER BY slug").fetchall()
    assert [r["slug"] for r in papers] == ["canonical"]
    assert papers[0]["url"] == "https://example.org/paper"
    attack = conn.execute("SELECT source_slug FROM attacks").fetchone()
    assert attack["source_slug"] == "canonical"
    assert kb.prune_papers(conn)["removed"] == 0
    conn.close()
