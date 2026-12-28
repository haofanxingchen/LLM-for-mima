"""End-to-end verification tests for:
1. 100% KB paper reproduction coverage (534/534 across Batches 1-14) with SKILL.md playbooks & receipts,
2. All 100 verified symmetric ciphers (251/251 KATs) and 100% attack-round paper provenance
   (long_horizon frontiers, Web /ciphers, /ciphers/<slug>, /benchmarks, and docs/cipher_attack_rounds.md),
3. All-534-Papers Knowledge Graph (API, Web /graph view, and standalone JSON/HTML/Markdown exports).
"""

from __future__ import annotations

import json
from pathlib import Path

from symagent import graph, health, kb, long_horizon, skills
from symagent.analysis.paper_repro_batch7 import REPRODUCTIONS_BATCH7
from symagent.analysis.paper_repro_batch8 import REPRODUCTIONS_BATCH8
from symagent.analysis.paper_repro_batch9 import REPRODUCTIONS_BATCH9
from symagent.analysis.paper_repro_batch10 import REPRODUCTIONS_BATCH10
from symagent.analysis.paper_repro_batch11 import REPRODUCTIONS_BATCH11
from symagent.analysis.paper_repro_batch12 import REPRODUCTIONS_BATCH12
from symagent.analysis.paper_repro_batch13 import REPRODUCTIONS_BATCH13
from symagent.analysis.paper_repro_batch14 import REPRODUCTIONS_BATCH14
from symagent.analysis.paper_repro_suite import REPRODUCTIONS, run_reproduction
from symagent.config import ROOT
from symagent.db import init_db
from symagent.web.app import create_app


def test_all_kb_papers_reproduced_with_skills_and_receipts(tmp_path):
    assert len(REPRODUCTIONS_BATCH7) == 37
    assert len(REPRODUCTIONS_BATCH8) == 35
    assert len(REPRODUCTIONS_BATCH9) == 40
    assert len(REPRODUCTIONS_BATCH10) == 49
    assert len(REPRODUCTIONS_BATCH11) == 45
    assert len(REPRODUCTIONS_BATCH12) == 29
    assert len(REPRODUCTIONS_BATCH13) == 23
    assert len(REPRODUCTIONS_BATCH14) == 36
    assert len(REPRODUCTIONS) >= 534

    conn = init_db(tmp_path / "full534.sqlite3")
    kb.ingest_all(conn)
    db_slugs = {r["slug"] for r in conn.execute("SELECT slug FROM papers").fetchall()}
    conn.close()

    assert len(db_slugs) == len(REPRODUCTIONS)
    assert set(REPRODUCTIONS.keys()) == db_slugs

    all_skills = {s["name"]: s for s in skills.list_skills()}
    receipts = json.loads((Path(ROOT) / "data" / "repro_534_results.json").read_text(encoding="utf-8"))
    assert len(receipts) == len(REPRODUCTIONS)

    for slug, meta in REPRODUCTIONS.items():
        assert receipts[slug]["verified"] is True, f"receipt unverified: {slug}"
        sk = all_skills.get(meta["skill_name"])
        assert sk is not None, f"missing SKILL.md for {slug} ({meta['skill_name']})"
        assert "paper-reproduction" in sk["tags"]
        assert slug in sk["content"]
        assert "严格边界" in sk["content"]


def test_live_representative_reproductions_across_batches_7_to_14():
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
        "openalex-preimages-for-z-mor-s-cayley-hash-function",  # Batch 10
        "icisc2006-nikova-threshold-impl",  # Batch 11 (3-share TI axioms)
        "m47-nakano2023-roccas",          # Batch 11 (Rocca-S draft TV1)
        "m47-todo2016-midori64-invariant",  # Batch 12 (Midori64 nonlinear invariant)
        "eprint-2026-2838-dkg",           # Batch 13 (Live AES CPA key recovery)
        "eprint-2026-1997",               # Batch 13 (FWHT vs naive LAT zero error)
        "dunkelman2010kasumi-sandwich",   # Batch 14 (KASUMI 3GPP KAT & S7 APN)
        "dobraunig2016mantis5",           # Batch 14 (MANTIS5 ePrint 2016/660 KAT)
        "banik2017gift-cofb",             # Batch 14 (GIFT-COFB NIST LWC KAT)
        "yang2019snow3g-vectorized",      # Batch 14 (SNOW 3G 128-EEA1 KAT & SQ)
        "alfardan2013rc4-tls",            # Batch 14 (RC4 Z2=0 empirical bias)
        "eichlseder2020mimc-algebraic",   # Batch 14 (MiMC GF(2^7) ANF degree)
        "li2024sha2-eurocrypt",           # Batch 14 (EUROCRYPT 2024 SHA-256/512)
    ]
    for slug in sample_slugs:
        res = run_reproduction(slug)
        assert res["verified"] is True, f"live repro failed for {slug}: {res}"


def test_all_100_ciphers_kat_and_attack_rounds_provenance(tmp_path):
    db_path = tmp_path / "ciphers100.sqlite3"
    conn = init_db(db_path)
    stats = kb.ingest_all(conn)
    assert stats["ciphers"] >= 100
    assert stats["papers"] >= 534
    assert stats["attacks"] >= 300

    ver = health.verify_vectors(conn)
    assert ver["ok"] is True
    assert ver["passed"] >= 251
    assert ver["failed"] == 0 and ver["skipped"] == 0

    frontiers = long_horizon.list_all_attack_frontiers(conn)
    assert len(frontiers) >= 100
    for f in frontiers:
        assert f["attack_count"] >= 1, f"cipher {f['cipher_slug']} has no attacks"
        assert f["best_source_slug"], f"cipher {f['cipher_slug']} missing source_slug"
        assert f["best_source_title"], f"cipher {f['cipher_slug']} missing paper title"

    # Spot-check refreshed SOTA & newly added ciphers
    sha256_f = long_horizon.get_cipher_attack_frontier(conn, "sha256")
    assert any(a["source_slug"] == "li2024sha2-eurocrypt" and a["rounds_broken"] == 39 for a in sha256_f["attacks"])
    kasumi_f = long_horizon.get_cipher_attack_frontier(conn, "kasumi")
    assert kasumi_f["best_attack"]["source_slug"] == "dunkelman2010kasumi-sandwich"
    assert kasumi_f["best_rounds_reached"] == 8
    conn.close()

    md_doc = Path(ROOT) / "docs" / "cipher_attack_rounds.md"
    json_doc = Path(ROOT) / "data" / "cipher_attack_rounds.json"
    assert md_doc.is_file() and "100 种对称密码算法攻击轮数与论文出处总览" in md_doc.read_text(encoding="utf-8")
    assert json_doc.is_file() and json.loads(json_doc.read_text(encoding="utf-8"))["total_ciphers"] >= 100

    # Verify Flask Web renders paper titles cleanly on /ciphers, /ciphers/<slug>, /benchmarks
    app = create_app(db_path=db_path)
    client = app.test_client()
    r_list = client.get("/ciphers")
    assert r_list.status_code == 200 and "最新攻击轮数与出处论文" in r_list.get_data(as_text=True)
    r_kasumi = client.get("/ciphers/kasumi")
    assert r_kasumi.status_code == 200
    body_k = r_kasumi.get_data(as_text=True)
    assert "dunkelman2010kasumi-sandwich" in body_k
    assert "A Practical-Time Related-Key Attack on the KASUMI" in body_k
    r_bench = client.get("/benchmarks?cipher=sha256")
    assert r_bench.status_code == 200 and "New Records in Collision Attacks on SHA-2" in r_bench.get_data(as_text=True)


def test_all_paper_knowledge_graph_and_web_routes(tmp_path):
    db_path = tmp_path / "kg534.sqlite3"
    conn = init_db(db_path)
    kb.ingest_all(conn)
    pkg = graph.build_paper_knowledge_graph(conn)
    conn.close()

    stats = pkg["stats"]
    total_p = stats["total_papers"]
    assert total_p >= 534
    assert stats["reproduced_papers"] == total_p
    assert stats["verified_papers"] == total_p
    assert stats["isolated_papers"] == 0
    assert stats["reproduction_coverage_pct"] == 100.0
    assert stats["node_types"]["paper"] == total_p
    assert stats["node_types"]["skill"] == total_p
    assert stats["node_types"]["cipher"] >= 100
    assert stats["node_types"]["method"] == 18
    assert stats["edge_types"]["reproduced_by"] == total_p
    assert stats["edge_types"]["extends"] > 200

    # Verify standalone exported artifacts
    kg_json = Path(ROOT) / "data" / "paper_knowledge_graph.json"
    kg_html = Path(ROOT) / "docs" / "paper_knowledge_graph.html"
    kg_md = Path(ROOT) / "docs" / "paper_knowledge_graph.md"
    assert kg_json.is_file() and kg_json.stat().st_size > 500_000
    assert kg_html.is_file() and "SymAgent 全知识库论文知识图谱" in kg_html.read_text(encoding="utf-8")
    assert kg_md.is_file() and f"{total_p}/{total_p}" in kg_md.read_text(encoding="utf-8")

    # Verify Flask Web /graph and /api/graph/papers endpoints
    app = create_app(db_path=db_path)
    client = app.test_client()
    r_html = client.get("/graph")
    assert r_html.status_code == 200
    assert "知识图谱" in r_html.get_data(as_text=True)
    r_api = client.get("/api/graph/papers")
    assert r_api.status_code == 200
    payload = r_api.get_json()
    assert payload["stats"]["total_papers"] == total_p
    assert payload["stats"]["isolated_papers"] == 0
