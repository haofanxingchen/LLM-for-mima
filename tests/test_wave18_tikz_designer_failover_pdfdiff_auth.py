"""Wave-18 comprehensive test suite:
1. ToSC-style SVG + LaTeX TikZ propagation diagrams & Linear Joint CP-SAT optimizer
2. Custom Cipher Designer & zero-code automated security auditor (/designer + MCP #46)
3. DeepSeek/LLM multi-provider failover chain & KV-prefix-safe fact-preserving compaction
4. PDF full-text attack extraction -> live KB best-rounds diff (/api/library/<id>/extract-attacks + MCP #47)
5. Optional Web auth (SYMAGENT_WEB_TOKEN), cross-origin CSRF guard, /api/health & Ctrl+K /api/quick-jump
6. CI kb-audit gate, Docker /api/health check & MCP Server 2.5 (47 tools)
"""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from symagent import config as cfg_lib
from symagent import kb, kb_extract, library, mcp_server, thesis_export
from symagent.agent import llm as llm_lib
from symagent.agent import sessions as sessions_lib
from symagent.analysis import custom_cipher_auditor as cca
from symagent.analysis import key_recovery_stitcher as krs
from symagent.config import ROOT
from symagent.db import init_db
from symagent.web.app import create_app


def test_linear_joint_cpsat_and_svg_tikz_diagrams(tmp_path):
    # Linear-hull Joint CP-SAT on PRESENT (1+3+1=5r)
    j_lin = krs.joint_optimize_spn_key_recovery(
        "present", total_rounds=5, r_in=1, r_out=1, attack_mode="linear", timeout=12.0, empirical_trials=16
    )
    assert j_lin["attack_mode"] == "linear_hull"
    assert j_lin["verified"] is True
    assert j_lin["solver_status"] in ("OPTIMAL", "FEASIBLE")
    assert len(j_lin["dist_round_cells"]) == 4  # R0..R3

    svg = krs.render_attack_svg(j_lin)
    tikz = krs.render_attack_tikz(j_lin)
    assert svg.startswith("<svg") and "</svg>" in svg and "PRESENT" in svg
    assert r"\begin{tikzpicture}" in tikz and r"\end{tikzpicture}" in tikz
    assert "dist R0" in tikz and "r\\_in" in tikz

    # Web diagram endpoints
    db_path = tmp_path / "kr_diag.sqlite3"
    init_db(db_path).close()
    app = create_app(db_path=db_path)
    client = app.test_client()

    r_svg = client.get("/api/key-recovery/diagram.svg?cipher=aes&attack_mode=differential&r_in=1&r_out=1")
    assert r_svg.status_code == 200 and "image/svg+xml" in r_svg.content_type
    assert "<svg" in r_svg.get_data(as_text=True)

    r_tex = client.get("/api/key-recovery/diagram.tex?cipher=aes&attack_mode=linear_hull&r_in=1&r_out=1")
    assert r_tex.status_code == 200
    assert r"\begin{tikzpicture}" in r_tex.get_data(as_text=True)

    r_j = client.get("/api/key-recovery/joint.json?cipher=present&attack_mode=linear&total_rounds=5&r_in=1&r_out=1&include_diagrams=1")
    assert r_j.status_code == 200
    jd = r_j.get_json()
    assert jd["attack_mode"] == "linear_hull"
    assert "<svg" in jd["diagram_svg"]
    assert r"\begin{tikzpicture}" in jd["diagram_tikz"]

    # Thesis pack now bundles TikZ + SVG key-recovery propagation figure
    conn = init_db(db_path)
    kb.ingest_all(conn)
    zbytes, meta = thesis_export.build_thesis_pack_zip(conn)
    conn.close()
    with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
        names = set(zf.namelist())
        assert "figures/key_recovery_present_propagation.svg" in names
        assert "figures/key_recovery_present_propagation.tex" in names


def test_custom_cipher_designer_and_mcp_tool(tmp_path):
    # Direct audit of built-in fast 32-bit template
    res = cca.audit_custom_cipher(cca.CUSTOM_CIPHER_TEMPLATES["mini32_toy_spn"], dist_rounds=3, r_in=1, r_out=1)
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["sbox_audit"]["differential_uniformity"] == 4
    assert res["sbox_audit"]["bct_invariants_ok"] is True
    assert len(res["avalanche_curve"]) == 6
    assert res["differential_trail"]["verified"] is True
    assert res["linear_trail"]["ok"] is True
    assert "<svg" in res["diagram_svg"]
    assert r"\begin{tikzpicture}" in res["diagram_tikz"]
    assert "graph TD" in res["dag_mermaid"] or "flowchart" in res["dag_mermaid"]
    assert "(set-logic QF_BV)" in res["formal_models"]["smt2"]
    assert "p cnf " in res["formal_models"]["cnf_preview"]

    # Reject non-bijective S-box cleanly
    with pytest.raises(ValueError, match="bijection"):
        cca.parse_custom_spec({"name": "BadSbox", "sbox": [0] * 16})

    # Web /designer page & /api/designer/audit
    db_path = tmp_path / "designer.sqlite3"
    init_db(db_path).close()
    app = create_app(db_path=db_path)
    client = app.test_client()
    assert client.get("/designer").status_code == 200
    r_post = client.post(
        "/api/designer/audit",
        json={"spec": cca.CUSTOM_CIPHER_TEMPLATES["mini32_toy_spn"], "dist_rounds": 2, "r_in": 1, "r_out": 1},
    )
    assert r_post.status_code == 200
    assert r_post.get_json()["verified"] is True

    # MCP Tool #46
    mcp_res = mcp_server.call_tool(
        "symagent_audit_custom_cipher",
        {"spec": "mini32_toy_spn", "dist_rounds": 2, "r_in": 1, "r_out": 1},
        db_path=db_path,
    )
    assert mcp_res["ok"] is True and mcp_res["verified"] is True


def test_llm_failover_chain_and_kv_safe_compaction(monkeypatch):
    # 1. Failover resolution picks ollama without key and configured cloud backup with key
    monkeypatch.setenv("SILICONFLOW_API_KEY", "sk-sf-test")
    fbs = cfg_lib.resolve_fallback_endpoints(
        {"provider": "deepseek", "fallback_providers": ["deepseek", "siliconflow", "ollama"]},
        tier="reasoning",
    )
    assert [f["provider"] for f in fbs] == ["siliconflow", "ollama"]
    assert "R1" in fbs[0]["model"]

    # 2. Automatic failover from primary HTTP 429 -> fallback 200 OK
    called_urls = []

    def fake_post(url, json=None, headers=None, timeout=None, stream=False):
        called_urls.append(url)
        if "deepseek.com" in url:
            return SimpleNamespace(status_code=429, text="rate limited", headers={}, close=lambda: None)
        return SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "application/json"},
            json=lambda: {
                "id": "fb-1",
                "model": "deepseek-ai/DeepSeek-V3",
                "choices": [{"message": {"role": "assistant", "content": "failover ok"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
            close=lambda: None,
        )

    monkeypatch.setattr(llm_lib.requests, "post", fake_post)
    client = llm_lib.LLMClient(
        base_url="https://api.deepseek.com/v1",
        api_key="sk-primary",
        model="deepseek-chat",
        provider="deepseek",
        max_retries=0,
        retry_backoff=0.0,
        fallbacks=[{
            "provider": "siliconflow",
            "base_url": "https://api.siliconflow.cn/v1",
            "api_key": "sk-sf-test",
            "model": "deepseek-ai/DeepSeek-V3",
        }],
    )
    resp = client.chat([{"role": "user", "content": "ping"}])
    assert resp["choices"][0]["message"]["content"] == "failover ok"
    assert resp["_failover"]["to_provider"] == "siliconflow"
    assert client.last_used_provider == "siliconflow"
    assert len(client.failover_events) == 1
    assert any("deepseek.com" in u for u in called_urls) and any("siliconflow.cn" in u for u in called_urls)

    # 3. KV-prefix-safe fact-preserving context compaction
    big_tool_json = json.dumps({
        "ok": True,
        "verified": True,
        "cipher": "present",
        "rounds": 5,
        "probability_log2": -20.0,
        "blob": "Z" * 12000,
    })
    msgs = [
        {"role": "system", "content": "STATIC_SYSTEM_PROMPT"},
        {"role": "user", "content": "PINNED_USER_GOAL"},
    ]
    for i in range(6):
        msgs.append({"role": "assistant", "content": f"step {i}", "tool_calls": [{"id": f"c{i}", "type": "function", "function": {"name": "run_experiment", "arguments": "{}"}}]})
        msgs.append({"role": "tool", "tool_call_id": f"c{i}", "content": big_tool_json})
    msgs.append({"role": "user", "content": "latest question"})

    compacted, changed = sessions_lib.compact_messages(msgs, max_chars=8000, keep_last=4)
    assert changed is True
    # System prompt AND initial user goal preserved verbatim for KV prefix cache!
    assert compacted[0]["content"] == "STATIC_SYSTEM_PROMPT"
    assert compacted[1]["content"] == "PINNED_USER_GOAL"
    # Compacted old tool digest keeps key numeric metrics!
    old_tool = next(m["content"] for m in compacted[2:-4] if m.get("role") == "tool")
    parsed_digest = json.loads(old_tool)
    assert parsed_digest["verified"] is True
    assert parsed_digest["cipher"] == "present"
    assert parsed_digest["probability_log2"] == -20.0
    assert "[compacted tool result]" in parsed_digest["_note"]


def test_pdf_library_extract_attacks_and_kb_diff(tmp_path, monkeypatch):
    db_path = tmp_path / "lib_diff.sqlite3"
    lib_dir = tmp_path / "lib_store"
    monkeypatch.setenv("SYMAGENT_LIBRARY_DIR", str(lib_dir))
    conn = init_db(db_path)
    # Seed one minimal cipher + existing 12-round differential attack
    conn.execute(
        "INSERT INTO ciphers (slug, name, family, block_bits, key_bits, rounds, verified) "
        "VALUES ('present', 'PRESENT', 'spn', 64, 80, 31, 1)"
    )
    conn.execute(
        "INSERT INTO attacks (cipher_slug, attack_type, rounds_broken, total_rounds, time_log2, data_log2, source_slug, year, verified) "
        "VALUES ('present', 'differential', 12, 31, 72.0, 62.0, 'wang2008', 2008, 1)"
    )
    conn.commit()

    paper_file = tmp_path / "new_present_2026.md"
    paper_file.write_text(
        "# Improved Differential Cryptanalysis on 19-Round PRESENT-80\n\n"
        "In this paper we present a new differential attack on 19-round PRESENT-80 "
        "with time complexity 2^75.4 and data complexity 2^61.2 chosen plaintexts.\n",
        encoding="utf-8",
    )
    archived = library.add_file(conn, paper_file, title="Improved Differential on 19-Round PRESENT-80", year=2026)

    res = kb_extract.extract_from_library_paper(conn, archived["paper_id"], mode="heuristic", apply=False)
    assert res["ok"] is True
    assert res["engine"] == "heuristic"
    assert len(res["records"]) >= 1
    rec = res["records"][0]
    assert rec["cipher_slug"] == "present"
    assert rec["verified"] is False
    assert rec["source_page"] == 1
    diff = rec["kb_diff"]
    assert diff["existing_best_rounds"] == 12
    assert diff["diff_status"] == "new_record"
    assert diff["delta_rounds"] == 7
    conn.close()

    # Web API + MCP tool #47
    app = create_app(db_path=db_path)
    client = app.test_client()
    r = client.post(f"/api/library/{archived['paper_id']}/extract-attacks", json={"mode": "heuristic", "apply": False})
    assert r.status_code == 200
    assert r.get_json()["new_record_count"] >= 1

    mcp_res = mcp_server.call_tool(
        "symagent_library_extract_attacks",
        {"paper_id": archived["paper_id"], "mode": "heuristic", "apply": False},
        db_path=db_path,
    )
    assert mcp_res["ok"] is True and mcp_res["new_record_count"] >= 1


def test_web_optional_auth_csrf_guard_and_ctrl_k_palette(tmp_path, monkeypatch):
    db_path = tmp_path / "web_sec.sqlite3"
    app_db_conn = init_db(db_path)
    app_db_conn.execute(
        "INSERT INTO ciphers (slug, name, family, block_bits, key_bits, rounds, verified) "
        "VALUES ('present', 'PRESENT', 'spn', 64, 80, 31, 1)"
    )
    app_db_conn.commit()
    app_db_conn.close()

    app = create_app(db_path=db_path)
    client = app.test_client()

    # 1. Default mode (no token): open + Ctrl+K quick-jump works
    monkeypatch.delenv("SYMAGENT_WEB_TOKEN", raising=False)
    r_h = client.get("/api/health")
    assert r_h.status_code == 200 and r_h.get_json()["auth_enabled"] is False
    r_qj = client.get("/api/quick-jump?q=present")
    assert r_qj.status_code == 200
    items = r_qj.get_json()["items"]
    assert any(it["kind"] == "cipher" and "/ciphers/present" in it["url"] for it in items)
    assert any(it["kind"] == "copilot" for it in items)

    # Cross-origin POST blocked by CSRF Origin guard
    r_csrf = client.post(
        "/api/designer/audit",
        json={"spec": cca.CUSTOM_CIPHER_TEMPLATES["mini32_toy_spn"]},
        headers={"Origin": "https://evil.attacker.invalid"},
    )
    assert r_csrf.status_code == 403

    # 2. Protected mode (SYMAGENT_WEB_TOKEN set)
    monkeypatch.setenv("SYMAGENT_WEB_TOKEN", "lab-secret-token-2026")
    assert client.get("/api/health").status_code == 200  # always exempt for Docker HEALTHCHECK
    assert client.get("/api/quick-jump?q=present").status_code == 401
    assert client.get("/").status_code == 302  # redirects to /login
    assert client.get("/login").status_code == 200

    # Bearer header unlocks API
    r_ok = client.get(
        "/api/quick-jump?q=present",
        headers={"Authorization": "Bearer lab-secret-token-2026"},
    )
    assert r_ok.status_code == 200

    # Form login sets HttpOnly cookie and unlocks pages
    r_login = client.post("/login", data={"token": "lab-secret-token-2026", "next": "/designer"})
    assert r_login.status_code == 302 and "/designer" in r_login.headers["Location"]
    assert client.get("/designer").status_code == 200


def test_ci_docker_and_mcp_47_tools():
    ci_txt = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "symagent kb-audit" in ci_txt
    docker_txt = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "/api/health" in docker_txt
    assert len(mcp_server.MCP_TOOLS) >= 47
    names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_audit_custom_cipher" in names
    assert "symagent_library_extract_attacks" in names
