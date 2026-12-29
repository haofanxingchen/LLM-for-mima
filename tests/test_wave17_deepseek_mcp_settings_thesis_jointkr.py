"""Wave-17 comprehensive tests:
1. LLMClient.from_config + chat_json (DeepSeek json_object mode + repair) + unified callers
2. MCP Server 2.4 updated 350/1050 specs + 45 tools (incl. library_distill & usage_stats & 24-cipher KR)
3. Web /settings masked config center & save isolation
4. Hybrid DeepSeek R1->V3->R1 two-stage mode + /team SSE stream & retry-step
5. One-click Thesis Reproducibility Pack ZIP (LaTeX booktabs + SVG + BibTeX + SHA-256 manifest) + Dockerfile
6. Joint CP-SAT Distinguisher + Key-Recovery Optimizer (ToSC-style, Lab 7)
"""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

from symagent import config as cfg_lib
from symagent import mcp_server, team, thesis_export
from symagent.agent import llm as llm_lib
from symagent.agent import loop as loop_lib
from symagent.analysis import key_recovery_stitcher as krs
from symagent.config import ROOT
from symagent.db import init_db
from symagent.web.app import create_app


def test_llm_from_config_chat_json_and_hybrid_deepseek(monkeypatch, tmp_path):
    client = llm_lib.LLMClient.from_config(
        {
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-test",
            "model": "deepseek-chat",
            "fast_model": "deepseek-chat",
            "reasoning_model": "deepseek-reasoner",
        },
        tier="reasoning",
    )
    assert client.model == "deepseek-reasoner"
    payload = client._build_payload(
        [{"role": "user", "content": "Give status"}],
        response_format={"type": "json_object"},
    )
    assert payload["response_format"] == {"type": "json_object"}
    # Auto-appends "json" hint required by DeepSeek json_object API
    assert "json" in payload["messages"][-1]["content"].lower()

    parsed, err = llm_lib.parse_json_payload('```json\n{"a": 1, "b": [2, 3,],}\n```')
    assert err is None and parsed == {"a": 1, "b": [2, 3]}

    # Hybrid DeepSeek: step 0 uses reasoning_model, step 1 uses fast_model!
    conn = init_db(tmp_path / "hybrid.sqlite3")
    monkeypatch.setattr(loop_lib, "load_config", lambda: {
        "llm": {
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-test",
            "model": "deepseek-chat",
            "fast_model": "deepseek-chat",
            "reasoning_model": "deepseek-reasoner",
            "temperature": 0.1,
            "max_tokens": 8192,
            "reasoning_max_tokens": 16384,
            "dynamic_tool_routing": True,
        }
    })
    step_models = []

    class HybridFakeClient:
        def __init__(self, base_url, api_key, model, timeout=180, **kwargs):
            self.model = model

        def chat(self, messages, tools=None, **kwargs):
            step_models.append(self.model)
            if len(step_models) == 1:
                return {
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "reasoning_content": "plan with reasoner",
                            "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "get_capabilities", "arguments": "{}"}}],
                        }
                    }],
                    "usage": {"total_tokens": 50},
                }
            return {
                "choices": [{"message": {"role": "assistant", "content": "executed with fast chat"}}],
                "usage": {"total_tokens": 30},
            }

    monkeypatch.setattr(loop_lib, "LLMClient", HybridFakeClient)
    events = []
    res = loop_lib.run_agent(
        conn, "test hybrid", max_tool_rounds=3, hybrid_deepseek=True, on_event=events.append
    )
    assert res["status"] == "completed"
    assert step_models == ["deepseek-reasoner", "deepseek-chat"]
    assert any(e.get("type") == "model_switch" and e.get("phase") == "hybrid_plan" for e in events)
    assert any(e.get("type") == "model_switch" and e.get("phase") == "hybrid_act" for e in events)
    conn.close()


def test_mcp_server_updated_specs_and_45_tools(tmp_path):
    assert len(mcp_server.MCP_TOOLS) >= 45
    names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_library_distill" in names
    assert "symagent_usage_stats" in names
    search_desc = next(t["description"] for t in mcp_server.MCP_TOOLS if t["name"] == "symagent_search_kb")
    assert "350" in search_desc and "1,050" in search_desc

    db_path = tmp_path / "mcp.sqlite3"
    init_db(db_path).close()
    u_res = mcp_server.call_tool("symagent_usage_stats", {}, db_path=db_path)
    assert "totals" in u_res
    kr_res = mcp_server.call_tool(
        "symagent_key_recovery_stitcher",
        {"cipher": "aes", "attack_mode": "linear_hull", "r_in": 1, "r_out": 1},
        db_path=db_path,
    )
    assert kr_res["verified"] is True and kr_res["attack_mode"] == "linear_hull"


def test_web_settings_masked_and_save_isolation(monkeypatch, tmp_path):
    cfg_file = tmp_path / "platform.yaml"
    env_file = tmp_path / ".env"
    monkeypatch.setattr(cfg_lib, "CONFIG_PATH", cfg_file)
    monkeypatch.setattr(cfg_lib, "ENV_PATH", env_file)
    for k in ("SYMAGENT_LLM_PROVIDER", "SYMAGENT_LLM_MODEL", "SYMAGENT_LLM_FAST_MODEL", "SYMAGENT_LLM_REASONING_MODEL", "SYMAGENT_LLM_BASE_URL"):
        monkeypatch.delenv(k, raising=False)

    saved = cfg_lib.save_llm_settings(
        {
            "provider": "deepseek",
            "model": "deepseek-chat",
            "fast_model": "deepseek-chat",
            "reasoning_model": "deepseek-reasoner",
            "dynamic_tool_routing": True,
            "hybrid_deepseek": True,
            "api_key": "sk-super-secret-value-1234",
        },
        config_path=cfg_file,
        env_path=env_file,
    )
    # Never leaks raw secret in platform.yaml or returned masked settings!
    assert "sk-super-secret-value-1234" not in cfg_file.read_text(encoding="utf-8")
    assert "sk-super-secret-value-1234" not in json.dumps(saved)
    assert saved["key_present"] is True
    assert "DEEPSEEK_API_KEY=sk-super-secret-value-1234" in env_file.read_text(encoding="utf-8")

    db_path = tmp_path / "settings.sqlite3"
    init_db(db_path).close()
    app = create_app(db_path=db_path)
    client = app.test_client()
    assert client.get("/settings").status_code == 200
    r_api = client.get("/api/settings")
    assert r_api.status_code == 200
    assert "sk-super-secret-value-1234" not in r_api.get_data(as_text=True)


def test_team_sse_stream_and_retry_step(monkeypatch, tmp_path):
    db_path = tmp_path / "team_sse.sqlite3"
    conn = init_db(db_path)
    run_row = team.create_run(conn, "Analyze PRESENT 4r", ["scout", "theorist"])
    # Simulate a paused failed step
    state = run_row["state"]
    state["steps"] = [{"role": "scout", "status": "llm_error", "summary": "", "error": "timeout"}]
    team._save_state(conn, run_row["id"], state, "paused", "timeout")
    conn.close()

    app = create_app(db_path=db_path)
    client = app.test_client()
    r_retry = client.post(f"/api/team/{run_row['id']}/retry-step", json={"role": "scout"})
    assert r_retry.status_code == 200
    assert r_retry.get_json()["removed_steps"] == 1

    # Stream team run (without LLM configured -> cleanly yields team_started & team_paused SSE frames!)
    monkeypatch.setattr(team, "load_config", lambda: {"llm": {"provider": "deepseek", "api_key": "", "model": "deepseek-chat"}})
    r_stream = client.post("/api/team/stream", json={"run_id": run_row["id"]})
    assert r_stream.status_code == 200
    assert "text/event-stream" in r_stream.content_type
    raw = r_stream.get_data(as_text=True)
    frames = [json.loads(ln[5:].strip()) for ln in raw.splitlines() if ln.startswith("data:")]
    types = [f.get("type") for f in frames]
    assert "team_started" in types and "team_paused" in types


def test_thesis_export_pack_and_docker_files(tmp_path):
    assert (ROOT / "Dockerfile").exists()
    assert (ROOT / "docker-compose.yml").exists()

    db_path = tmp_path / "thesis.sqlite3"
    conn = init_db(db_path)
    out_zip = tmp_path / "pack.zip"
    zip_bytes, meta = thesis_export.build_thesis_pack_zip(conn, out_path=out_zip)
    conn.close()
    assert meta["ok"] is True
    assert out_zip.exists() and len(zip_bytes) > 1000
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        assert "tables/eval40_ablation.tex" in names
        assert "tables/key_recovery_24ciphers.tex" in names
        assert "tables/flagship_attack_frontiers.tex" in names
        assert "tables/platform_scale_summary.tex" in names
        assert "figures/eval40_ablation_chart.svg" in names
        assert "figures/flagship_security_margin.svg" in names
        assert "MANIFEST_REPRODUCIBILITY.md" in names
        assert r"\begin{table}" in zf.read("tables/eval40_ablation.tex").decode("utf-8")

    app = create_app(db_path=db_path)
    resp = app.test_client().get("/api/export/thesis-pack.zip")
    assert resp.status_code == 200
    assert "zip" in resp.content_type


def test_joint_cpsat_key_recovery_optimizer():
    res = krs.joint_optimize_spn_key_recovery("present", total_rounds=5, r_in=1, r_out=1, timeout=10.0, empirical_trials=24)
    assert res["verified"] is True
    assert res["joint_stitch"]["complexity"]["valid_attack"] is True
    assert res["joint_outer_subkey_bits"] <= res["naive_outer_subkey_bits"]

    sweep = krs.joint_sweep_spn_splits("present", total_rounds=5, timeout_per_split=6.0)
    assert sweep["verified"] is True
    assert sweep["best_split"] is not None
    assert sweep["splits_evaluated"] >= 3
