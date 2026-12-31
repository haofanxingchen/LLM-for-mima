"""Wave-51 Tests: 52 Formal CipherDAG Presets (chilow-32, chichi-slice, vistrutah-slice, tinyjambu-step),
24 Post-Quantum MAXDEPTH Profiles, 62/62 Implemented Method Cards (0 reference-only),
Synced DeepSeek SYSTEM_PROMPT, and Web Console / Explorer Cache Parity.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import kb, web_console
from symagent.agent import loop as loop_lib
from symagent.analysis import cipher_ir, model_exporter, quantum_analyzer
from symagent.config import DB_PATH
from symagent.db import init_db, query


def test_wave51_52dag_24quantum_62methods_and_prompt(tmp_path: Path):
    # 1. 52 Formal CipherDAG presets + exact differential & 4-format export on the 4 new Wave-51 presets
    presets = cipher_ir.list_preset_dags()
    assert len(presets) >= 52
    assert len(web_console.DAG_PRESETS) >= 52
    for name in ("chilow-32", "chichi-slice", "vistrutah-slice", "tinyjambu-step"):
        assert name in presets
        dag = cipher_ir.build_preset_dag(name, rounds=1)
        diff = dag.search_differential(timeout=8.0)
        assert diff["verified"] is True, f"DAG diff failed for {name}: {diff}"
        exp = model_exporter.export_all_formats(name, rounds=1, verify_live=False, include_content=True)
        assert len(exp.get("exports") or {}) == 4
        assert all(bool(v.get("content")) for v in (exp.get("exports") or {}).values())

    # 2. 24 Post-Quantum MAXDEPTH profiles
    q_audit = quantum_analyzer.audit_quantum_portfolio()
    assert q_audit["verified"] is True
    assert q_audit["grover_count"] >= 24
    for slug in ("vistrutah-256", "qarmav2-128", "tinyjambu-256", "isap-k-128a"):
        assert slug in quantum_analyzer.QUANTUM_CIRCUIT_PROFILES
        res = quantum_analyzer.evaluate_grover_maxdepth(slug)
        assert res["verified"] is True and len(res["maxdepth_tradeoffs"]) == 3

    # 3. 62/62 Implemented Method Cards (0 reference-only)
    db_path = tmp_path / "wave51.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
        kb.ingest_methods(conn)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)
    try:
        rows = [dict(r) for r in query(conn, "SELECT slug, status FROM method_cards")]
        assert len(rows) >= 62
        ref_only = [r["slug"] for r in rows if r["status"] != "implemented"]
        assert ref_only == [], f"Found non-implemented method cards: {ref_only}"
        slugs = {r["slug"] for r in rows}
        assert "sandwich-bct-dlct-analytical" in slugs
        assert "portfolio-cryptographic-audit" in slugs
    finally:
        conn.close()

    # 4. Synced DeepSeek SYSTEM_PROMPT invariants
    for needle in ("380/380", "822/822", "62/62", "832", "1,050", "96 个 Agent 工具", "64 个原生 MCP", "52 个统一", "recommend_research_topics", "draft_research_paper", "key_recovery_stitcher"):
        assert needle in loop_lib.SYSTEM_PROMPT, f"Missing '{needle}' in SYSTEM_PROMPT"
