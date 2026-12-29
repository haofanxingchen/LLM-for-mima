"""Phase 63–64 (Direction 5) tests:
- Real power-trace TVLA Welch's t-test (|t| > 4.5) & 256-hypothesis AES-Sbox CPA recovery
- POST /api/masking-lab/trace-analyze (both simulated demo & uploaded CSV)
- Multi-facet KG filtering & subgraph export (/api/graph/subgraph.json & /api/graph/subgraph.dot)
- /skills Repro-Tier filtering & badges
- Clean workspace hygiene (zero 0-byte placeholder skill dirs)
"""
from __future__ import annotations

from pathlib import Path

from symagent.analysis import sidechannel_masking_fault_lab
from symagent.config import KB_DIR
from symagent.web.app import create_app


def test_direction5_tvla_and_cpa_trace_analyzer():
    # 1. Built-in realistic AES HW+noise trace simulation -> detects TVLA leakage AND recovers exact key byte 0x5A!
    res = sidechannel_masking_fault_lab.analyze_power_traces(demo_key_byte=0x5A, num_traces=240, num_samples=32, seed=42)
    assert res["verified"] is True
    assert res["tvla"]["leakage_detected"] is True
    assert res["tvla"]["max_abs_t"] > 4.5
    assert res["cpa"]["recovered_key_hex"] == "0x5a"
    assert res["cpa"]["demo_key_exact_match"] is True

    # 2. Uploaded CSV power traces via HTTP POST /api/masking-lab/trace-analyze
    from symagent.ciphers.rijndael_256 import _SBOX as _AES_SBOX
    import random

    rng = random.Random(1337)
    rows = ["group,pt_byte,s0,s1,s2,s3,s4,s5"]
    secret_k = 0xA3
    for i in range(120):
        g = "fixed" if i % 2 == 0 else "random"
        pt = 0x11 if g == "fixed" else rng.randrange(256)
        hw = _AES_SBOX[pt ^ secret_k].bit_count()
        s = [round(rng.gauss(0, 0.8), 3) for _ in range(6)]
        s[3] = round(s[3] + 2.0 * (hw - 4.0) + (2.0 if g == "fixed" else 0.0), 3)
        rows.append(f"{g},{pt}," + ",".join(str(x) for x in s))

    app = create_app()
    client = app.test_client()
    resp = client.post("/api/masking-lab/trace-analyze", json={"csv_text": "\n".join(rows)})
    assert resp.status_code == 200
    d = resp.get_json()
    assert d["mode"] == "uploaded_csv"
    assert d["tvla"]["leakage_detected"] is True and d["tvla"]["peak_sample"] == 3
    assert d["cpa"]["recovered_key_hex"] == "0xa3" and d["cpa"]["peak_sample"] == 3


def test_direction5_graph_subgraph_export_skills_tiers_and_clean_skills_dir():
    app = create_app()
    client = app.test_client()

    r_json = client.get("/api/graph/subgraph.json?tier=Tier-1&year_min=2024&year_max=2026")
    assert r_json.status_code == 200
    sub = r_json.get_json()
    assert sub["papers_matched"] > 0
    assert sub["nodes_count"] >= sub["papers_matched"]

    r_dot = client.get("/api/graph/subgraph.dot?cipher=aes&year_min=2020")
    assert r_dot.status_code == 200
    dot_txt = r_dot.get_data(as_text=True)
    assert "digraph SymAgentSubgraph" in dot_txt and "->" in dot_txt

    r_sk = client.get("/skills?tier=Tier-1")
    assert r_sk.status_code == 200
    assert "Tier-1" in r_sk.get_data(as_text=True)

    # Verify zero empty/0-byte placeholder directories under kb/skills/
    empty_dirs = [
        d.name for d in (KB_DIR / "skills").iterdir()
        if d.is_dir() and not any(d.iterdir())
    ]
    assert empty_dirs == [], f"Found stray empty skill dirs: {empty_dirs}"
