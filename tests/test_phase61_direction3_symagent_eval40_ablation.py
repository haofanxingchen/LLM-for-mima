"""Phase 61 (Direction 3) tests: SymAgent-Eval-40 Agent Ablation Benchmark Suite."""
from __future__ import annotations

from pathlib import Path

from symagent import db as db_lib, evals_benchmark, mcp_server
from symagent.agent.tools import TOOL_SCHEMAS
from symagent.web.app import create_app


def test_symagent_eval40_ablation_and_monotonic_gain():
    conn = db_lib.init_db()
    try:
        rep = evals_benchmark.run_eval_ablation_suite(conn, record_db=True, export_paths=True)
        assert rep["all_verified"] is True
        assert rep["total_tasks"] == 40
        assert rep["categories_count"] == 8

        a = rep["ablation"]["config_a_baseline"]["accuracy_pct"]
        b = rep["ablation"]["config_b_kb_only"]["accuracy_pct"]
        c = rep["ablation"]["config_c_full_symagent"]["accuracy_pct"]
        assert c == 100.0
        assert c > b > a, f"Expected monotonic ablation C > B > A, got A={a}, B={b}, C={c}"
        assert rep["ablation"]["config_c_full_symagent"]["hallucination_or_overclaim_pct"] == 0.0
        assert rep["ablation"]["config_c_full_symagent"]["solver_verified_pct"] == 100.0

        # Real experiments & runs persisted in SQLite
        exp_n = conn.execute("SELECT COUNT(*) FROM experiments WHERE slug LIKE 'symagent-eval40-%'").fetchone()[0]
        run_n = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        assert exp_n >= 3 and run_n >= 3

        # Artifacts written
        assert Path("docs/symagent_eval_ablation.md").exists()
        assert Path("data/symagent_eval_ablation.json").exists()
    finally:
        conn.close()


def test_symagent_eval40_mcp_agent_and_web():
    assert len(mcp_server.MCP_TOOLS) >= 43
    mcp_res = mcp_server.call_tool("symagent_eval_ablation_suite", {})
    assert mcp_res["all_verified"] is True and mcp_res["total_tasks"] == 40

    adv = next(s for s in TOOL_SCHEMAS if s["function"]["name"] == "run_advanced_primitive")
    enum_vals = adv["function"]["parameters"]["properties"]["primitive"]["enum"]
    assert "symagent_eval_ablation_suite" in enum_vals and len(enum_vals) >= 51

    app = create_app()
    client = app.test_client()
    for route in ("/eval-bench", "/api/eval-bench.json"):
        resp = client.get(route)
        assert resp.status_code == 200
