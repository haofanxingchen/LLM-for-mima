"""Comprehensive tests for DeepSeek V3/R1 full-stack adaptation & live-LLM ablation."""
from __future__ import annotations

import json

from symagent import config as cfg_lib
from symagent import evals_benchmark, roles, usage
from symagent.agent import llm as llm_lib
from symagent.agent import loop as loop_lib
from symagent.agent import sessions
from symagent.agent import tools as tools_lib
from symagent.db import init_db


def test_deepseek_provider_config_and_profiles(monkeypatch):
    for k in (
        "SYMAGENT_LLM_MODEL",
        "SYMAGENT_LLM_FAST_MODEL",
        "SYMAGENT_LLM_REASONING_MODEL",
        "SYMAGENT_LLM_BASE_URL",
        "SYMAGENT_LLM_MAX_TOKENS",
        "SYMAGENT_LLM_REASONING_MAX_TOKENS",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SYMAGENT_LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-deepseek")
    cfg = cfg_lib.load_config()
    llm_cfg = cfg["llm"]
    assert llm_cfg["model"] == "deepseek-chat"
    assert llm_cfg["fast_model"] == "deepseek-chat"
    assert llm_cfg["reasoning_model"] == "deepseek-reasoner"
    assert llm_cfg["max_tokens"] == 8192
    assert llm_cfg["reasoning_max_tokens"] == 16384
    assert llm_cfg["supports_prefix_cache"] is True

    p_chat = llm_lib.detect_model_profile("deepseek-chat", "https://api.deepseek.com/v1", "deepseek")
    p_reas = llm_lib.detect_model_profile("deepseek-reasoner", "https://api.deepseek.com/v1", "deepseek")
    assert p_chat["family"] == "deepseek-chat" and p_chat["omit_temperature"] is False
    assert p_reas["family"] == "deepseek-reasoner" and p_reas["omit_temperature"] is True
    assert p_reas["supports_reasoning_content"] is True
    assert p_reas["default_max_tokens"] == 16384


def test_deepseek_reasoner_message_sanitization_and_payload():
    raw_messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "turn 1"},
        {"role": "assistant", "content": "old answer", "reasoning_content": "old cot should be stripped"},
        {"role": "tool", "tool_call_id": "orphan_1", "content": "orphan should be dropped"},
        {"role": "user", "content": "turn 2 part A"},
        {"role": "user", "content": "turn 2 part B"},
        {
            "role": "assistant",
            "content": "",
            "reasoning_content": "active cot must stay",
            "tool_calls": [{"id": "call_ok", "type": "function", "function": {"name": "get_cipher", "arguments": "{}"}}],
        },
        {"role": "tool", "tool_call_id": "call_ok", "content": "{\"ok\": true}"},
    ]
    cleaned = llm_lib.sanitize_messages_for_model(
        raw_messages, model="deepseek-reasoner", base_url="https://api.deepseek.com/v1", provider="deepseek"
    )
    # Prior assistant reasoning_content stripped
    assert "reasoning_content" not in cleaned[2]
    # Orphan tool dropped & adjacent users merged
    assert all(m.get("tool_call_id") != "orphan_1" for m in cleaned)
    user_msgs = [m for m in cleaned if m.get("role") == "user"]
    assert len(user_msgs) == 2
    assert "turn 2 part A" in user_msgs[1]["content"] and "turn 2 part B" in user_msgs[1]["content"]
    # Current-turn assistant reasoning_content preserved
    active_asst = [m for m in cleaned if m.get("role") == "assistant"][-1]
    assert active_asst.get("reasoning_content") == "active cot must stay"

    # Reasoner payload omits temperature and enforces >=8192 max_tokens headroom
    client = llm_lib.LLMClient("https://api.deepseek.com/v1", "sk-test", "deepseek-reasoner", provider="deepseek")
    payload = client._build_payload(raw_messages, temperature=0.2, max_tokens=2048, stream=True)
    assert "temperature" not in payload
    assert payload["max_tokens"] >= 8192
    assert payload["stream"] is True
    assert payload["stream_options"] == {"include_usage": True}


def test_llm_client_chat_stream_sse_reassembly(monkeypatch):
    sse_lines = [
        ": keep-alive",
        'data: {"id":"cmpl-1","model":"deepseek-reasoner","choices":[{"index":0,"delta":{"reasoning_content":"Step 1: "}}]}',
        'data: {"id":"cmpl-1","model":"deepseek-reasoner","choices":[{"index":0,"delta":{"reasoning_content":"check DDT."}}]}',
        'data: {"id":"cmpl-1","model":"deepseek-reasoner","choices":[{"index":0,"delta":{"content":"Done."}}]}',
        'data: {"id":"cmpl-1","model":"deepseek-reasoner","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"tc_1","type":"function","function":{"name":"get_","arguments":"{\\"sl"}}]}}]}',
        'data: {"id":"cmpl-1","model":"deepseek-reasoner","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"cipher","arguments":"ug\\":\\"aes\\"}"}}]}}]}',
        'data: {"id":"cmpl-1","model":"deepseek-reasoner","choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":200,"total_tokens":1200,"prompt_cache_hit_tokens":800,"prompt_cache_miss_tokens":200,"completion_tokens_details":{"reasoning_tokens":150}}}',
        "data: [DONE]",
    ]

    class FakeResp:
        status_code = 200
        headers = {"Content-Type": "text/event-stream"}

        def iter_lines(self, decode_unicode=True):
            for ln in sse_lines:
                yield ln

        def close(self):
            pass

    monkeypatch.setattr(llm_lib.requests, "post", lambda *a, **kw: FakeResp())
    client = llm_lib.LLMClient("https://api.deepseek.com/v1", "sk-x", "deepseek-reasoner", provider="deepseek")
    events = []
    data = client.chat_stream([{"role": "user", "content": "hi"}], on_event=events.append)
    msg = data["choices"][0]["message"]
    assert msg["reasoning_content"] == "Step 1: check DDT."
    assert msg["content"] == "Done."
    assert msg["tool_calls"][0]["function"]["name"] == "get_cipher"
    assert json.loads(msg["tool_calls"][0]["function"]["arguments"]) == {"slug": "aes"}
    assert data["usage"]["prompt_cache_hit_tokens"] == 800
    assert any(e["type"] == "reasoning_delta" for e in events)
    assert any(e["type"] == "content_delta" for e in events)


def test_usage_tracks_deepseek_cache_hit_and_savings(tmp_path):
    conn = init_db(tmp_path / "usage.sqlite3")
    rec = usage.record_usage(
        conn,
        "deepseek",
        "deepseek-reasoner",
        "agent",
        {
            "usage": {
                "prompt_tokens": 10000,
                "completion_tokens": 2000,
                "total_tokens": 12000,
                "prompt_cache_hit_tokens": 8500,
                "prompt_cache_miss_tokens": 1500,
                "completion_tokens_details": {"reasoning_tokens": 1400},
            }
        },
    )
    assert rec is not None
    assert rec["cache_hit_tokens"] == 8500
    assert rec["reasoning_tokens"] == 1400
    assert rec["estimated_cost_usd"] > 0

    summ = usage.summary(conn)
    assert summ["totals"]["cache_hit_rate_pct"] == 85.0
    assert summ["totals"]["reasoning_tokens"] == 1400
    assert summ["totals"]["estimated_cache_savings_usd"] > 0
    conn.close()


def test_dynamic_tool_routing_json_repair_and_dsml_fallback():
    # Up-to-date SYSTEM_PROMPT check
    assert "380/380" in loop_lib.SYSTEM_PROMPT
    assert "1,050" in loop_lib.SYSTEM_PROMPT
    assert "key_recovery_stitcher" in loop_lib.SYSTEM_PROMPT

    # Compact deterministic routing from 79 tools down to <=35 tools
    routed, groups = tools_lib.route_tool_schemas("分析 PRESENT 的差分和 S 盒", tools_lib.TOOL_SCHEMAS)
    assert len(routed) < len(tools_lib.TOOL_SCHEMAS)
    assert len(routed) <= 35
    names = [x["function"]["name"] for x in routed]
    assert names == sorted(names)  # strictly deterministic for KV prefix cache
    assert "load_tool_group" in names and "finish" in names and "semantic_kb_search" in names

    # JSON repair self-healing
    args1, err1 = loop_lib.parse_tool_arguments('```json\n{"slug": "aes",}\n```')
    assert err1 is None and args1 == {"slug": "aes"}
    args2, err2 = loop_lib.parse_tool_arguments('here is args: {"rounds": 4} thanks')
    assert err2 is None and args2 == {"rounds": 4}
    args3, err3 = loop_lib.parse_tool_arguments("{broken_json_no_quotes")
    assert err3 is not None and args3 == {}

    # DeepSeek DSML fallback extraction
    dsml = '<｜DSML｜invoke name="get_cipher"><｜DSML｜parameter name="slug">"present"</｜DSML｜parameter></｜DSML｜invoke>'
    calls = loop_lib.extract_fallback_tool_calls(dsml, {"get_cipher", "finish"})
    assert len(calls) == 1
    assert calls[0]["function"]["name"] == "get_cipher"
    assert json.loads(calls[0]["function"]["arguments"]) == {"slug": "present"}

    # Structured JSON-valid compaction
    big = {"ok": True, "items": [{"idx": i, "blob": "A" * 500} for i in range(60)]}
    comp = loop_lib.compact_tool_payload(big, max_chars=4000)
    assert len(comp) <= 4000
    parsed = json.loads(comp)
    assert parsed["ok"] is True


def test_role_dual_model_routing_and_kv_prefix_stability(monkeypatch, tmp_path):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "lmem"))
    conn = init_db(tmp_path / "dual.sqlite3")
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

    seen_models = []
    seen_sys = []

    class CaptureClient:
        def __init__(self, base_url, api_key, model, timeout=180, **kwargs):
            seen_models.append(model)
            self.model = model

        def chat(self, messages, tools=None, **kwargs):
            seen_sys.append(messages[0]["content"])
            return {
                "choices": [{"message": {"role": "assistant", "content": "ok", "reasoning_content": "think"}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120, "prompt_cache_hit_tokens": 80},
            }

    monkeypatch.setattr(loop_lib, "LLMClient", CaptureClient)
    r_theorist = loop_lib.run_agent(conn, "analyze AES", role="theorist", max_tool_rounds=1)
    r_exp = loop_lib.run_agent(conn, "run PRESENT exp", role="experimenter", max_tool_rounds=1)
    assert r_theorist["model"] == "deepseek-reasoner"
    assert r_exp["model"] == "deepseek-chat"
    assert seen_models == ["deepseek-reasoner", "deepseek-chat"]
    # Static system prompt does not contain dynamic living-memory header
    assert "## 共享活记忆" not in seen_sys[0]
    conn.close()


def test_live_llm_ablation_runner_with_mock_deepseek(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "live_eval.sqlite3")
    # Unconfigured check first
    monkeypatch.setattr(cfg_lib, "load_config", lambda: {"llm": {"provider": "deepseek", "api_key": "", "model": "deepseek-chat"}})
    monkeypatch.setattr("symagent.config.load_config", lambda: {"llm": {"provider": "deepseek", "api_key": "", "model": "deepseek-chat"}})
    unconf = evals_benchmark.run_live_llm_ablation(conn, limit=2)
    assert unconf["ok"] is False and unconf["llm_configured"] is False

    # Configured mocked DeepSeek run
    fake_cfg = {
        "llm": {
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-mock",
            "model": "deepseek-chat",
            "fast_model": "deepseek-chat",
            "reasoning_model": "deepseek-reasoner",
            "temperature": 0.1,
            "max_tokens": 8192,
            "reasoning_max_tokens": 16384,
            "dynamic_tool_routing": True,
        }
    }
    monkeypatch.setattr("symagent.config.load_config", lambda: fake_cfg)
    monkeypatch.setattr(loop_lib, "load_config", lambda: fake_cfg)

    class MockDeepSeekEvalClient:
        def __init__(self, *a, **kw):
            self.step = 0

        def chat(self, messages, tools=None, **kwargs):
            self.step += 1
            if tools and self.step == 1:
                return {
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [{
                                "id": "c1",
                                "type": "function",
                                "function": {"name": "semantic_kb_search", "arguments": json.dumps({"query": "SPECK Lipmaa"})},
                            }],
                        }
                    }],
                    "usage": {"prompt_tokens": 1000, "completion_tokens": 50, "total_tokens": 1050, "prompt_cache_hit_tokens": 700},
                }
            return {
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "SPECK32/64 推荐采用 Lipmaa-Moriai XDP+ / Wallen LAC+ SAT 建模（arx-linear-wallen-automaton）；3 轮 PRESENT 活跃 S 盒 4，概率 2^-8。",
                    }
                }],
                "usage": {"prompt_tokens": 1200, "completion_tokens": 100, "total_tokens": 1300, "prompt_cache_hit_tokens": 960},
            }

    monkeypatch.setattr(loop_lib, "LLMClient", MockDeepSeekEvalClient)
    rep = evals_benchmark.run_live_llm_ablation(conn, model="deepseek-chat", limit=2, export_paths=False)
    assert rep["ok"] is True
    assert rep["model"] == "deepseek-chat"
    assert rep["ablation"]["config_c_full_symagent"]["cache_hit_rate_pct"] > 50.0
    assert rep["ablation"]["config_c_full_symagent"]["estimated_cost_usd"] > 0
    conn.close()
