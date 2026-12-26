"""Tests for the zero-friction user-friendly SymAgent Copilot UX (engine, Web UI, CLI)."""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from symagent import cli, copilot
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


@pytest.fixture()
def isolated_db(tmp_path: Path) -> Path:
    dst = tmp_path / "symagent_copilot_test.db"
    shutil.copy2(DB_PATH, dst)
    return dst


def test_copilot_plan_and_autonomous_execution_across_diverse_prompts(isolated_db: Path, tmp_path: Path) -> None:
    conn = init_db(isolated_db)
    try:
        before_count = len(copilot.list_copilot_runs(conn, limit=100))
        # 1. SPECK32 comprehensive + formal model export + evolve
        plan_only = copilot.execute_copilot_request(
            conn,
            "帮我全面分析 SPECK32 的差分、线性与进化区分器，并导出 SAT CNF 和 SMT-LIB2 模型",
            mode="local",
            plan_only=True,
        )
        assert plan_only["status"] == "planned"
        assert "speck" in plan_only["understanding"]["ciphers"]
        assert len(plan_only["plan"]) >= 3
        assert len(plan_only["followups"]) == 3

        r1 = copilot.execute_copilot_request(
            conn,
            "帮我全面分析 SPECK32 的差分、线性与进化区分器，并导出 SAT CNF 和 SMT-LIB2 模型",
            mode="local",
            workspace=tmp_path / "ws1",
        )
        assert r1["status"] == "completed"
        assert r1["verified"] is True
        assert all(s["ok"] for s in r1["steps"])
        assert "SPECK" in r1["summary_md"]

        # 2. PRESENT vs GIFT S-box comparison & affine equivalence
        r2 = copilot.execute_copilot_request(
            conn,
            "对比 PRESENT 和 GIFT 的 S 盒分支数、回旋镖均匀度与仿射等价性",
            mode="local",
            workspace=tmp_path / "ws2",
        )
        assert r2["status"] == "completed"
        assert r2["verified"] is True
        assert r2["understanding"]["ciphers"][:2] == ["present", "gift"]
        assert any("仿射等价" in s["title"] or "sbox" in s["title"].lower() for s in r2["steps"])

        # 3. Deoxys-BC-256 RTK + literature search
        r3 = copilot.execute_copilot_request(
            conn,
            "分析 Deoxys-BC-256 4 轮单密钥和相关调柄密钥活跃 S 盒对比并找论文",
            mode="local",
            workspace=tmp_path / "ws3",
        )
        assert r3["status"] == "completed"
        assert r3["verified"] is True
        assert "deoxys-bc" in r3["understanding"]["ciphers"]
        assert any(s["tool"] == "semantic_kb_search" for s in r3["steps"])

        # 4. Poly1305 one-time key-reuse forgery
        r4 = copilot.execute_copilot_request(
            conn,
            "演示 Poly1305 一次性密钥重用伪造攻击",
            mode="local",
            workspace=tmp_path / "ws4",
        )
        assert r4["status"] == "completed"
        assert r4["verified"] is True
        assert "poly1305" in r4["understanding"]["ciphers"]

        # 5. Poseidon2 ZK CICO algebraic interpolation
        r5 = copilot.execute_copilot_request(
            conn,
            "分析 Poseidon2 零知识 CICO 代数插值",
            mode="local",
            workspace=tmp_path / "ws5",
        )
        assert r5["status"] == "completed"
        assert r5["verified"] is True
        assert "poseidon2" in r5["understanding"]["ciphers"]

        # 6. Open-ended vague prompt (user doesn't even name a cipher!)
        r6 = copilot.execute_copilot_request(
            conn,
            "帮我随便跑一个有意思的密码分析演示",
            mode="local",
            workspace=tmp_path / "ws6",
        )
        assert r6["status"] == "completed"
        assert r6["verified"] is True
        assert len(r6["steps"]) >= 2

        # History persistence check
        hist = copilot.list_copilot_runs(conn, limit=100)
        assert len(hist) == before_count + 6
        assert hist[0]["prompt"] == "帮我随便跑一个有意思的密码分析演示"
    finally:
        conn.close()


def test_copilot_auto_mode_graceful_fallback_without_llm(
    isolated_db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        copilot,
        "llm_status",
        lambda: {"configured": False, "model": "(未配置)", "base_url": "(未配置)", "provider": "default"},
    )
    conn = init_db(isolated_db)
    try:
        res = copilot.execute_copilot_request(
            conn,
            "演示 Poly1305 一次性密钥重用伪造攻击",
            mode="auto",
            workspace=tmp_path / "ws_auto",
        )
        assert res["status"] == "completed"
        assert res["verified"] is True
        assert res["engine_used"] == "local-autonomous"
    finally:
        conn.close()


def test_web_copilot_and_revamped_home_ui(isolated_db: Path) -> None:
    app = create_app(db_path=isolated_db)
    client = app.test_client()

    # Home page
    r_home = client.get("/")
    assert r_home.status_code == 200
    home_html = r_home.get_data(as_text=True)
    assert "智能副驾" in home_html
    assert "立即自动分析" in home_html
    assert "更多工具" in home_html

    # Copilot studio page
    r_cop = client.get("/copilot?prompt=分析%20Poly1305&autorun=0")
    assert r_cop.status_code == 200
    cop_html = r_cop.get_data(as_text=True)
    assert "智能密码分析副驾" in cop_html
    assert "一键自主执行" in cop_html

    # Plan API
    r_plan = client.post("/api/copilot/plan", json={"prompt": "对比 PRESENT 和 GIFT 的 S 盒"})
    assert r_plan.status_code == 200
    plan_data = r_plan.get_json()
    assert plan_data["status"] == "planned"
    assert len(plan_data["plan"]) >= 2

    # Run API
    r_run = client.post(
        "/api/copilot/run",
        json={"prompt": "演示 Poly1305 一次性密钥重用伪造攻击", "mode": "local"},
    )
    assert r_run.status_code == 200
    run_data = r_run.get_json()
    assert run_data["status"] == "completed"
    assert run_data["verified"] is True
    assert run_data["steps"]

    # History API
    r_hist = client.get("/api/copilot/history")
    assert r_hist.status_code == 200
    hist_data = r_hist.get_json()
    assert len(hist_data) >= 1
    assert "Poly1305" in hist_data[0]["prompt"]


def test_cli_ask_and_quickstart(
    isolated_db: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "_conn", lambda: init_db(isolated_db))

    rc_qs = cli.main(["quickstart", "--json"])
    assert rc_qs == 0
    qs_out = json.loads(capsys.readouterr().out)
    assert qs_out["ciphers"] >= 51
    assert qs_out["reproducible_papers"] >= 160
    assert qs_out["agent_tools"] >= 76

    rc_plan = cli.main(["ask", "对比", "PRESENT", "和", "GIFT", "S盒", "--plan-only", "--mode", "local"])
    assert rc_plan == 0
    plan_out = capsys.readouterr().out
    assert "自主规划" in plan_out

    rc_ask = cli.main(["ask", "演示 Poly1305 一次性密钥重用伪造攻击", "--mode", "local", "--json"])
    assert rc_ask == 0
    ask_data = json.loads(capsys.readouterr().out)
    assert ask_data["status"] == "completed"
    assert ask_data["verified"] is True


def test_copilot_llm_agent_message_extraction(
    isolated_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from symagent.agent import loop as agent_loop

    monkeypatch.setattr(
        copilot,
        "llm_status",
        lambda: {"configured": True, "model": "deepseek-chat", "base_url": "https://api.deepseek.com/v1", "provider": "deepseek"},
    )

    def fake_run_agent(conn, goal, max_tool_rounds=10, **kwargs):
        return {
            "status": "completed",
            "summary": "## LLM 自主分析完成\nPoly1305 伪造攻击已通过独立验签。",
            "session_id": 77,
            "messages": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": goal},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "run_advanced_primitive",
                                "arguments": json.dumps({"primitive": "poly1305_forgery", "params": {}}),
                            },
                        }
                    ],
                },
                {
                    "role": "tool",
                    "tool_call_id": "call_1",
                    "content": json.dumps({"ok": True, "result": {"forged_tag_valid": True, "recovered_r_matches": True, "verified": True}}),
                },
            ],
        }

    monkeypatch.setattr(agent_loop, "run_agent", fake_run_agent)
    conn = init_db(isolated_db)
    try:
        res = copilot.execute_copilot_request(conn, "演示 Poly1305 伪造", mode="auto")
        assert res["status"] == "completed"
        assert res["verified"] is True
        assert res["session_id"] == 77
        assert "deepseek-chat" in res["engine_used"]
        assert len(res["steps"]) == 1
        assert res["steps"][0]["tool"] == "run_advanced_primitive"
        assert res["steps"][0]["ok"] is True
    finally:
        conn.close()


def test_visual_workbench_pages_and_actions(isolated_db: Path) -> None:
    app = create_app(db_path=isolated_db)
    client = app.test_client()

    # Global terminal drawer present on home & workbench
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "global-cli-drawer" in r_home.get_data(as_text=True)

    r_wb = client.get("/workbench")
    assert r_wb.status_code == 200
    wb_html = r_wb.get_data(as_text=True)
    assert "可视化操作工作台" in wb_html
    assert "80 篇论文一键复现" in wb_html

    r_cat = client.get("/api/workbench/catalog")
    assert r_cat.status_code == 200
    cat = r_cat.get_json()
    assert len(cat["ciphers"]) >= 51
    assert len(cat["repro_papers"]) >= 160
    assert len(cat["sboxes"]) >= 15

    # 1. KAT verify
    r1 = client.post("/api/workbench/run", json={"action": "verify_cipher", "params": {"cipher": "poly1305"}})
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["ok"] is True
    assert d1["data"]["passed"] >= 1

    # 2. CLAASP CipherDAG
    r2 = client.post("/api/workbench/run", json={"action": "cipher_dag", "params": {"preset": "speck32", "rounds": 2}})
    assert r2.status_code == 200
    assert r2.get_json()["ok"] is True

    # 3. Formal 4-format model export with downloadable content
    r3 = client.post("/api/workbench/run", json={"action": "export_model", "params": {"preset": "present", "rounds": 1}})
    assert r3.status_code == 200
    d3 = r3.get_json()
    assert d3["ok"] is True
    assert len(d3["download_files"]) == 4
    assert all(f["content"] and f["verified"] for f in d3["download_files"])

    # 4. S-box deep comparison & affine equivalence
    r4 = client.post("/api/workbench/run", json={"action": "sbox_compare", "params": {"sbox_a": "present", "sbox_b": "gift"}})
    assert r4.status_code == 200
    d4 = r4.get_json()
    assert d4["ok"] is True
    assert d4["data"]["equivalence"]["affine_equivalent"] is False

    # 5. Live 80-paper reproduction
    r5 = client.post("/api/workbench/run", json={"action": "repro_paper", "params": {"paper": "eprint-2024-877"}})
    assert r5.status_code == 200
    assert r5.get_json()["ok"] is True

    # 6. Semantic search
    r6 = client.post("/api/workbench/run", json={"action": "semantic_search", "params": {"query": "密钥承诺 AEAD"}})
    assert r6.status_code == 200
    assert len(r6.get_json()["data"]["results"]) >= 1

    # 7. All 12 frontier demos verified live (including 4 new standards: ChaCha20-Poly1305, ARIA, BLAKE2s, Chaskey)
    for demo_id in (
        "deoxys", "poly1305", "poseidon2", "qarma64", "serpent", "lowmc",
        "blake3", "siphash", "chacha20-poly1305", "aria", "blake2s", "chaskey",
    ):
        r7 = client.post("/api/workbench/run", json={"action": "frontier_demo", "params": {"demo": demo_id}})
        assert r7.status_code == 200, f"frontier_demo {demo_id} failed: {r7.get_data(as_text=True)}"
        assert r7.get_json()["ok"] is True

    # 8. Dashboard analytics API, Markdown report export, and upgraded browsing pages
    r_ana = client.get("/api/dashboard/analytics")
    assert r_ana.status_code == 200
    ana = r_ana.get_json()
    assert ana["counts"]["ciphers"] >= 55
    assert ana["counts"]["method_cards"] >= 40
    assert ana["counts"]["papers"] >= 433
    assert len(ana["families"]) >= 6
    assert len(ana["paper_years"]) >= 5

    r_run_cp = client.post("/api/copilot/run", json={"prompt": "分析 ARIA 的对合扩散矩阵和分支数", "mode": "local"})
    assert r_run_cp.status_code == 200
    run_id = r_run_cp.get_json()["id"]
    r_exp = client.get(f"/api/copilot/export/{run_id}")
    assert r_exp.status_code == 200
    assert "SymAgent 自主研究报告" in r_exp.get_data(as_text=True)

    for url, marker in [
        ("/ciphers", "family-pills"),
        ("/ciphers/aria", "live-kat-btn"),
        ("/ciphers/chacha20-poly1305", "RFC 8439"),
        ("/literature", "lit-filter"),
        ("/capabilities", "cap-filter"),
        ("/skills", "run-skill-repro"),
    ]:
        resp = client.get(url)
        assert resp.status_code == 200, f"GET {url} failed"
        assert marker in resp.get_data(as_text=True)


def test_web_cli_console_and_default_web_launch(
    isolated_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from symagent.config import ROOT

    app = create_app(db_path=isolated_db)
    client = app.test_client()

    r_page = client.get("/console")
    assert r_page.status_code == 200
    assert "命令行工作台" in r_page.get_data(as_text=True)

    # Real CLI subcommand inside Web console
    r_qs = client.post("/api/console/run", json={"command": "symagent quickstart --json"})
    assert r_qs.status_code == 200
    d_qs = r_qs.get_json()
    assert d_qs["ok"] is True
    assert d_qs["exit_code"] == 0
    parsed = json.loads(d_qs["stdout"])
    assert parsed["ciphers"] >= 51

    # Safety: block recursive server subcommands and bare interactive ask
    r_blk = client.post("/api/console/run", json={"command": "web"})
    assert r_blk.status_code == 200
    assert r_blk.get_json()["ok"] is False

    r_ask_empty = client.post("/api/console/run", json={"command": "ask"})
    assert r_ask_empty.status_code == 200
    assert r_ask_empty.get_json()["ok"] is False

    # Default `symagent` (no args) launches Web with auto-open browser
    called = {}

    def fake_cmd_web(ns):
        called["host"] = ns.host
        called["port"] = ns.port
        called["no_browser"] = ns.no_browser
        return 0

    monkeypatch.setattr(cli, "cmd_web", fake_cmd_web)
    assert cli.main([]) == 0
    assert called == {"host": "127.0.0.1", "port": 8000, "no_browser": False}

    # One-click Windows launcher present
    bat = ROOT / "启动SymAgent.bat"
    assert bat.exists()
    assert "-m symagent web" in bat.read_text(encoding="utf-8")
