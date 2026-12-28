"""End-to-end verification tests for 100% KB paper reproduction coverage (498/498),
all 258 new/refreshed SKILL.md playbooks (Batches 7-13), the All-498-Papers
Knowledge Graph (API, Web /graph view, and standalone JSON/HTML/Markdown exports).
"""

from __future__ import annotations

import json
from pathlib import Path

from symagent import graph, kb, skills
from symagent.analysis.paper_repro_batch7 import REPRODUCTIONS_BATCH7
from symagent.analysis.paper_repro_batch8 import REPRODUCTIONS_BATCH8
from symagent.analysis.paper_repro_batch9 import REPRODUCTIONS_BATCH9
from symagent.analysis.paper_repro_batch10 import REPRODUCTIONS_BATCH10
from symagent.analysis.paper_repro_batch11 import REPRODUCTIONS_BATCH11
from symagent.analysis.paper_repro_batch12 import REPRODUCTIONS_BATCH12
from symagent.analysis.paper_repro_batch13 import REPRODUCTIONS_BATCH13
from symagent.analysis.paper_repro_suite import REPRODUCTIONS, run_reproduction
from symagent.config import ROOT
from symagent.db import init_db
from symagent.web.app import create_app


def test_all_498_kb_papers_reproduced_with_skills_and_receipts(tmp_path):
    assert len(REPRODUCTIONS_BATCH7) == 37
    assert len(REPRODUCTIONS_BATCH8) == 35
    assert len(REPRODUCTIONS_BATCH9) == 40
    assert len(REPRODUCTIONS_BATCH10) == 49
    assert len(REPRODUCTIONS_BATCH11) == 45
    assert len(REPRODUCTIONS_BATCH12) == 29
    assert len(REPRODUCTIONS_BATCH13) == 23
    assert len(REPRODUCTIONS) == 498

    conn = init_db(tmp_path / "full498.sqlite3")
    kb.ingest_all(conn)
    db_slugs = {r["slug"] for r in conn.execute("SELECT slug FROM papers").fetchall()}
    conn.close()

    assert len(db_slugs) == 498
    assert set(REPRODUCTIONS.keys()) == db_slugs

    all_skills = {s["name"]: s for s in skills.list_skills()}
    receipts = json.loads((Path(ROOT) / "data" / "repro_498_results.json").read_text(encoding="utf-8"))
    assert len(receipts) == 498

    for slug, meta in REPRODUCTIONS.items():
        assert receipts[slug]["verified"] is True, f"receipt unverified: {slug}"
        sk = all_skills.get(meta["skill_name"])
        assert sk is not None, f"missing SKILL.md for {slug} ({meta['skill_name']})"
        assert "paper-reproduction" in sk["tags"]
        assert slug in sk["content"]
        assert "严格边界" in sk["content"]


def test_live_representative_reproductions_across_batches_7_to_13():
    sample_slugs = [
        "biham1990differential",          # Batch 7
        "arxiv-2612-14685",               # Batch 7 (GF(3^3) PN/4-uniform ternary power)
        "eprint-2026-2013",               # Batch 7 (Walsh-DLCT identity)
        "cid2018bct",                     # Batch 8 (AES/PRESENT/SKINNY BCT)
        "eprint-2026-1473",               # Batch 8 (Four-wise boomerang)
        "courtois2000xl",                 # Batch 9 (XL Macaulay GF(2) solve)
        "arxiv-2611-39688",               # Batch 9 (PRSC watermark distinguisher)
        "biryukov1999slide",              # Batch 10 (100-round live slide attack)
        "arxiv-2611-13459",               # Batch 10 (SL2 Cayley hash collision)
        "openalex-preimages-for-z-mor-s-cayley-hash-function",  # Batch 10 (Euclidean SL2 preimage)
        "icisc2006-nikova-threshold-impl",  # Batch 11 (3-share TI axioms)
        "m47-nakano2023-roccas",          # Batch 11 (Rocca-S draft TV1)
        "m47-todo2016-midori64-invariant",  # Batch 12 (Midori64 nonlinear invariant)
        "eprint-2026-2838-dkg",           # Batch 13 (Live AES CPA key recovery)
        "eprint-2026-1997",               # Batch 13 (FWHT vs naive LAT zero error)
    ]
    for slug in sample_slugs:
        res = run_reproduction(slug)
        assert res["verified"] is True, f"live repro failed for {slug}: {res}"


def test_all_498_paper_knowledge_graph_and_web_routes(tmp_path):
    db_path = tmp_path / "kg498.sqlite3"
    conn = init_db(db_path)
    kb.ingest_all(conn)
    pkg = graph.build_paper_knowledge_graph(conn)
    conn.close()

    stats = pkg["stats"]
    assert stats["total_papers"] == 498
    assert stats["reproduced_papers"] == 498
    assert stats["verified_papers"] == 498
    assert stats["isolated_papers"] == 0
    assert stats["reproduction_coverage_pct"] == 100.0
    assert stats["node_types"]["paper"] == 498
    assert stats["node_types"]["skill"] == 498
    assert stats["node_types"]["method"] == 18
    assert stats["edge_types"]["reproduced_by"] == 498
    assert stats["edge_types"]["extends"] > 200

    # Verify standalone exported artifacts
    kg_json = Path(ROOT) / "data" / "paper_knowledge_graph.json"
    kg_html = Path(ROOT) / "docs" / "paper_knowledge_graph.html"
    kg_md = Path(ROOT) / "docs" / "paper_knowledge_graph.md"
    assert kg_json.is_file() and kg_json.stat().st_size > 500_000
    assert kg_html.is_file() and "SymAgent 全知识库论文知识图谱" in kg_html.read_text(encoding="utf-8")
    assert kg_md.is_file() and "498/498" in kg_md.read_text(encoding="utf-8")

    # Verify Flask Web /graph and /api/graph/papers endpoints
    app = create_app(db_path=db_path)
    client = app.test_client()
    r_html = client.get("/graph")
    assert r_html.status_code == 200
    assert "知识图谱" in r_html.get_data(as_text=True)
    r_api = client.get("/api/graph/papers")
    assert r_api.status_code == 200
    payload = r_api.get_json()
    assert payload["stats"]["total_papers"] == 498
    assert payload["stats"]["isolated_papers"] == 0
