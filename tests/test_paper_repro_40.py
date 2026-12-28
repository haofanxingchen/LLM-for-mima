"""Tests for the 6 advanced cryptanalytic primitives, 40-paper reproduction suite,
40 verified paper SKILL.md playbooks, FTS5 skill indexing, and KB deduplication.
"""

from __future__ import annotations

import json
from pathlib import Path

from symagent import db_audit, kb, skills
from symagent.agent import tools
from symagent.analysis import advanced_primitives as ap
from symagent.analysis import paper_repro_suite as prs
from symagent.config import KB_DIR, ROOT
from symagent.db import init_db


def test_six_advanced_primitives_verified():
    # 1. Impossible Boomerang CP-SAT proof + feasible sanity pair
    ib = ap.check_impossible_boomerang("present", upper_rounds=1, lower_rounds=1, timeout=15.0)
    assert ib["verified"] is True
    assert ib["impossible_proved"] is True
    assert ib["sanity_feasible_pair"] is not None

    # 2. Super-Sbox Rebound inbound on LED MDS column
    sb = ap.solve_super_sbox_inbound("led", (1, 0, 0, 0), None)
    assert sb["verified"] is True
    assert sb["matched_diff_paths"] >= 1
    assert sb["rebound_dof_log2"] >= 16.0

    # 3. Simon's algorithm exact quantum-distribution simulation on 6-bit Even-Mansour
    sim = ap.simulate_simon_even_mansour(n_bits=6, seed=42)
    assert sim["verified"] is True
    assert sim["all_inputs_verified"] is True
    assert sim["non_orthogonal_mass"] == 0.0

    # 3b. Quantum resource bounds
    q_cns = ap.estimate_quantum_resources("AES-256-DM", 128, 256, method="cns")
    assert q_cns["verified"] is True
    assert abs(q_cns["queries_log2"] - 51.2) < 1e-6

    # 4. Kelsey-Kohno Diamond Structure & live Herding
    dia = ap.build_diamond_structure(hash_bits=12, leaf_log2=4, seed=42)
    assert dia["verified"] is True
    assert dia["verified_leaf_paths"] == 16
    assert dia["herding_verified"] is True

    # 5. Fresh-key ML Statistical Feature Distinguisher + negative control
    ml = ap.evaluate_feature_distinguisher(
        "present", rounds=3, input_diff=0xF,
        train_samples=600, test_samples=600, control_rounds=7, seed=42,
    )
    assert ml["verified"] is True
    assert ml["test"]["accuracy"] > 0.85
    assert abs(ml["negative_control"]["z_score"]) < 3.5

    # 6. Biclique partition & exact column branch numbers
    bic = ap.evaluate_biclique_partition(
        "HIGHT", key_bits=128, total_rounds=32, biclique_rounds=4,
        delta_bits=8, nabla_bits=8, active_sbox_fraction=0.42, matching_bits=16,
    )
    assert bic["verified"] is True
    assert bic["gain_over_brute_force_bits"] > 1.0

    bn_led = ap.compute_linear_branch_number("led")
    bn_mid = ap.compute_linear_branch_number("midori")
    bn_sk = ap.compute_linear_branch_number("skinny")
    bn_pr = ap.compute_linear_branch_number("prince")
    assert (bn_led["differential_branch_number"], bn_led["linear_branch_number"], bn_led["is_mds"]) == (5, 5, True)
    assert (bn_mid["differential_branch_number"], bn_mid["linear_branch_number"]) == (4, 4)
    assert (bn_sk["differential_branch_number"], bn_sk["linear_branch_number"]) == (2, 2)
    assert (bn_pr["differential_branch_number"], bn_pr["linear_branch_number"]) == (4, 4)


def test_40_paper_registry_skills_and_receipts(tmp_path):
    items = prs.list_reproductions()
    assert len(items) >= 160
    assert len({it["paper_slug"] for it in items}) == len(items)
    assert len({it["skill_name"] for it in items}) == len(items)

    # Verify all 80 papers exist in KB and 0 duplicate titles after ingestion
    conn = init_db(tmp_path / "kb40.sqlite3")
    stats = kb.ingest_all(conn)
    assert stats["skills"] >= 214
    audit = db_audit.audit(conn)
    assert audit["fts"]["ok"] is True
    assert audit["duplicates"]["papers"]["title_groups_count"] == 0

    all_skills = {s["name"]: s for s in skills.list_skills()}
    lead_skill_names = {s["name"] for s in skills.for_role("lead")}
    for it in items:
        row = conn.execute("SELECT slug, title FROM papers WHERE slug=?", (it["paper_slug"],)).fetchone()
        assert row is not None, f"paper slug missing from KB: {it['paper_slug']}"
        skill = all_skills.get(it["skill_name"])
        assert skill is not None, f"SKILL.md missing for {it['skill_name']}"
        assert skill["description"]
        assert "paper-reproduction" in skill["tags"]
        assert it["paper_slug"] in skill["content"]
        assert "严格边界" in skill["content"]
        # Ensure paper skills do NOT bloat role prompts
        assert it["skill_name"] not in lead_skill_names

    # FTS5 search finds newly generated paper skills
    found = kb.search(conn, "Even-Mansour Simon", kind="skill", limit=5)
    assert any(r["slug"] == "paper-arxiv-2604-25509-simon-em" for r in found["skills"])
    conn.close()

    # Live verified receipts file has all 40 batch-1 & 80 combined verified=True
    receipts_path = ROOT / "data" / "repro_40_results.json"
    assert receipts_path.exists()
    receipts = json.loads(receipts_path.read_text(encoding="utf-8"))
    assert len(receipts) == 40
    for slug, rec in receipts.items():
        assert rec["verified"] is True, f"receipt not verified for {slug}"

    receipts80_path = ROOT / "data" / "repro_80_results.json"
    assert receipts80_path.exists()
    receipts80 = json.loads(receipts80_path.read_text(encoding="utf-8"))
    assert len(receipts80) == 80
    for slug, rec in receipts80.items():
        assert rec["verified"] is True, f"combined receipt not verified for {slug}"

    receipts160_path = ROOT / "data" / "repro_160_results.json"
    assert receipts160_path.exists()
    receipts160 = json.loads(receipts160_path.read_text(encoding="utf-8"))
    assert len(receipts160) >= 160
    for slug, rec in receipts160.items():
        assert rec["verified"] is True, f"160-receipt not verified for {slug}"

    receipts240_path = ROOT / "data" / "repro_240_results.json"
    assert receipts240_path.exists()
    receipts240 = json.loads(receipts240_path.read_text(encoding="utf-8"))
    assert len(receipts240) >= 240
    for it in items:
        rec = receipts240[it["paper_slug"]]
        assert rec["verified"] is True, f"240-receipt not verified for {it['paper_slug']}"


def test_representative_fast_paper_repros_and_agent_tools(tmp_path):
    # Live-run fast representative papers spanning categories A, C, D, F, H, I, J, K
    fast_slugs = [
        "eprint-2026-328",
        "eprint-2025-206",
        "eprint-2024-1008-impossible-boomerang",
        "eprint-2024-250-anemoi-six-worlds",
        "eprint-2026-2700",
        "eprint-2026-3005",
        "eprint-2026-1050-gd-rebound-aes256",
        "doi-10-1007-s00145-015-9206-4",
        "arxiv-2604-25509",
        "eprint-2026-3157",
    ]
    for slug in fast_slugs:
        res = prs.run_reproduction(slug)
        assert res["verified"] is True, f"live repro failed for {slug}"

    # Verify new Agent tools work via execute_tool
    conn = init_db(tmp_path / "tools.sqlite3")
    kb.ingest_all(conn)
    ctx = tools.ToolContext(conn=conn, workspace=tmp_path)
    out_list = tools.execute_tool("list_paper_reproductions", {}, ctx)
    assert out_list["ok"] is True
    assert out_list["result"]["count"] >= 160

    out_repro = tools.execute_tool("reproduce_paper", {"paper": "arxiv-2604-25509"}, ctx)
    assert out_repro["ok"] is True
    assert out_repro["result"]["verified"] is True

    out_prim = tools.execute_tool("run_advanced_primitive", {"primitive": "branch_number", "cipher": "led"}, ctx)
    assert out_prim["ok"] is True
    assert out_prim["result"]["is_mds"] is True
    conn.close()
