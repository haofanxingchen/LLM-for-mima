"""Wave-33 Tests: 24 Unified SPN Ciphers (`orthros`, `forkskinny`, `spook`, `saturnin`),
46 Formal `CipherDAG` Presets (including `salsa20-qr` & `blake3-g` with CNF/SMT2/LP/MZN export),
DeepSeek / LLM Spend Cap Guardrails (`SYMAGENT_MAX_COST_USD`, pre-flight cost estimator, `/api/usage/budget`),
Agent Tool #91 (`hunt_kb_and_research_gaps`), and MCP Tool #59 (`symagent_kb_gap_hunter`).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from symagent import kb, mcp_server, usage
from symagent.agent import tools as tools_lib
from symagent.analysis import cipher_ir, model_exporter, spn, spn_ciphers
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_wave33_24spn_and_46_cipherdag_formal_solvers():
    assert len(spn_ciphers.ALL_SPN_SPECS) >= 24
    for slug in ("orthros", "forkskinny", "spook", "saturnin"):
        assert slug in spn_ciphers.ALL_SPN_SPECS
        spec = spn_ciphers.ALL_SPN_SPECS[slug]
        # Verify exact differential search on 1 round completes & verifies cleanly
        r1 = spn.search(spec, 1, timeout=10.0)
        assert r1.status in ("optimal", "feasible") and r1.active_sboxes >= 1

    presets = cipher_ir.list_preset_dags()
    assert len(presets) >= 46
    for p in ("orthros", "forkskinny", "spook", "saturnin", "salsa20-qr", "blake3-g"):
        assert p in presets
        dag = cipher_ir.build_preset_dag(p, rounds=1)
        assert dag.summary()["nodes"] >= 4

    # Verify formal 4-format export on new ARX preset blake3-g
    exp = model_exporter.export_all_formats("blake3-g", rounds=1, verify_live=False, include_content=True)
    assert exp["verified"] is True
    assert exp["exports"]["dimacs_cnf"]["clauses"] > 0
    assert "(assert" in exp["exports"]["smt_lib2"]["content"]


def test_wave33_budget_guardrail_agent91_and_mcp59(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "wave33.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        # Record a sample DeepSeek call & verify spend guardrail triggers when exceeded
        usage.record_usage(
            conn,
            "deepseek",
            "deepseek-chat",
            "director",
            {"usage": {"prompt_tokens": 100000, "completion_tokens": 20000, "prompt_cache_hit_tokens": 60000}},
        )
        st_ok = usage.check_budget_status(conn, max_cost_usd=5.0)
        assert st_ok["ok"] is True and st_ok["exceeded"] is False and st_ok["total_spent_usd"] > 0

        st_over = usage.check_budget_status(conn, max_cost_usd=0.0001)
        assert st_over["exceeded"] is True

        monkeypatch.setenv("SYMAGENT_MAX_COST_USD", "0.0001")
        with pytest.raises(usage.BudgetExceededError):
            usage.enforce_budget_guardrail(conn)
        monkeypatch.delenv("SYMAGENT_MAX_COST_USD", raising=False)

        # Pre-flight DeepSeek Director cost estimate
        est = usage.estimate_director_run_cost_usd(researchers=5, model="deepseek-chat", cache_hit_rate=0.65)
        assert est["estimated_cost_usd"] < est["uncached_cost_usd"]
        assert est["estimated_savings_usd"] > 0

        # Agent Tool #91
        assert len(tools_lib.TOOL_SCHEMAS) >= 91
        ctx = tools_lib.ToolContext(conn=conn, workspace=tmp_path)
        ag_res = tools_lib.execute_tool("hunt_kb_and_research_gaps", {"limit": 5}, ctx)
        assert ag_res["ok"] is True and ag_res["result"]["kb_readiness_score"] >= 95.0
    finally:
        conn.close()

    # Web /usage budget card & /api/usage/budget
    client = create_app(db_path=db_path).test_client()
    r_u = client.get("/usage")
    assert r_u.status_code == 200 and "usage-budget-card" in r_u.get_data(as_text=True)

    r_b = client.get("/api/usage/budget")
    assert r_b.status_code == 200 and r_b.get_json()["ok"] is True

    # MCP Server >= 59 native tools (`symagent_kb_gap_hunter`)
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    mcp_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(mcp_names) >= 59 and "symagent_kb_gap_hunter" in mcp_names

    mcp_call = mcp_server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "symagent_kb_gap_hunter", "arguments": {"limit": 5}},
        },
        db_path=db_path,
    )
    assert mcp_call["result"]["isError"] is False
    data = json.loads(mcp_call["result"]["content"][0]["text"])
    assert data["ok"] is True and "notifications" in data
