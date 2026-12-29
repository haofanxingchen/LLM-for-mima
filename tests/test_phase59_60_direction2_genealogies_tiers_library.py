"""Phase 59–60 (Direction 2) tests:
- Multi-method x multi-year attack evolution genealogies (+30 verified benchmarks -> 685+)
- /api/ciphers/<slug>/evolution.json & SVG timeline on /attack-rounds
- 3-Tier reproduction depth classification across all 1,050 papers (Tier-1 / Tier-2 / Tier-3)
- Curated full-text PDF/RFC library hydration (15 official NIST/IETF docs, 30 approved page-cited cards)
"""
from __future__ import annotations

from symagent import db as db_lib, graph as graph_lib, library as library_lib
from symagent.analysis import kb_freshness_auditor, paper_repro_suite
from symagent.web.app import create_app


def test_direction2_flagship_genealogies_and_evolution_api():
    conn = db_lib.init_db()
    try:
        total_atk = conn.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
        assert total_atk >= 685
        # Verify multi-method genealogies on key flagship ciphers
        for slug, min_cnt in (("camellia", 5), ("sm3", 7), ("chacha20", 8), ("poseidon2", 4), ("blake3", 4), ("craft", 5)):
            cnt = conn.execute("SELECT COUNT(*) FROM attacks WHERE cipher_slug=?", (slug,)).fetchone()[0]
            assert cnt >= min_cnt, f"{slug} only has {cnt} attacks (< {min_cnt})"

        app = create_app()
        client = app.test_client()
        for slug in ("aes", "sm3", "chacha20", "poseidon2", "craft"):
            resp = client.get(f"/api/ciphers/{slug}/evolution.json")
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["count"] >= 4
            assert len(data["methods"]) >= 2

        ar_resp = client.get("/attack-rounds")
        assert ar_resp.status_code == 200
        assert "evo-cipher" in ar_resp.get_data(as_text=True)
    finally:
        conn.close()


def test_direction2_three_tier_reproduction_classification():
    items = paper_repro_suite.list_reproductions()
    assert len(items) >= 1050
    tiers = {x["repro_tier_short"] for x in items}
    assert tiers.issubset({"Tier-1", "Tier-2", "Tier-3"})
    assert "Tier-1" in tiers and "Tier-2" in tiers

    st = paper_repro_suite.reproduction_stats()
    assert "by_tier" in st
    assert sum(st["by_tier"].values()) == st["total_reproductions"]

    conn = db_lib.init_db()
    try:
        pkg = graph_lib.build_paper_knowledge_graph(conn)
        assert "repro_tiers" in pkg["analytics"]
        assert sum(pkg["analytics"]["repro_tiers"].values()) >= 1050
        p_nodes = [n for n in pkg["nodes"] if n["type"] == "paper"]
        assert all(n.get("repro_tier_short") in ("Tier-1", "Tier-2", "Tier-3") for n in p_nodes)
    finally:
        conn.close()


def test_direction2_fulltext_library_cards_and_audit():
    conn = db_lib.init_db()
    try:
        st = library_lib.stats(conn)
        assert st["papers"] >= 15, f"Expected >=15 library papers, got {st}"
        assert st["total_cards"] >= 30, f"Expected >=30 library cards, got {st}"
        assert st["cards"].get("approved", 0) >= 30

        app = create_app()
        client = app.test_client()
        r = client.get("/library")
        assert r.status_code == 200
        html = r.get_data(as_text=True)
        assert "NIST SP 800-232" in html and "FIPS 197" in html

        # 17-point kb-audit remains 100% green
        audit = kb_freshness_auditor.run_kb_freshness_audit(conn)
        assert audit["all_verified"] is True and audit["total_issues"] == 0
    finally:
        conn.close()
