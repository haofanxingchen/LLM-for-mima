"""Wave-19 comprehensive test suite:
1. KB 356 ciphers (+6 frontier: hctr2, aegis-128x2, ciminion, neptune, schwaemm, rocca),
   0 unverified attacks in collected.yaml, and honest >=80% Tier-1/2 paper reproductions
2. 83 Agent tools (audit_custom_cipher, joint_key_recovery, render_attack_diagram, library_extract_attacks)
   with dynamic intent routing & direct tool execution
3. 4-architecture Custom Cipher Designer (spn4, arx, feistel, sbox8)
4. Copilot multi-turn session resume (session_id forwarding) & inline SVG/TikZ UI
5. Experiment 21 verified receipt in platform_research_benchmarks.json/.md
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml

from symagent import copilot as copilot_lib
from symagent.agent import loop as loop_lib, sessions as sessions_lib, tools as tools_lib
from symagent.analysis import custom_cipher_auditor as cca, paper_repro_suite as prs
from symagent.ciphers import create_cipher, supported
from symagent.config import KB_DIR, ROOT
from symagent.db import init_db
from symagent.web.app import create_app


def test_kb_356_ciphers_zero_unverified_attacks_and_repro_tiers():
    sup = set(supported())
    assert len(sup) >= 356
    for slug in ("hctr2", "aegis-128x2", "ciminion", "neptune", "schwaemm", "rocca"):
        assert slug in sup, f"missing frontier cipher {slug}"

    # Round-trip encrypt/decrypt verification for all 6 new primitives
    cases = [
        ("hctr2", "000102030405060708090a0b0c0d0e0f", "101112131415161718191a1b1c1d1e1f", "00" * 32),
        ("aegis-128x2", "000102030405060708090a0b0c0d0e0f", "101112131415161718191a1b1c1d1e1f", "01" * 64),
        ("ciminion", "01" * 24, "", "02" * 24),
        ("neptune", "", "", "03" * 32),
        ("schwaemm", "000102030405060708090a0b0c0d0e0f", "00" * 32, "04" * 32),
        ("rocca", "05" * 32, "06" * 16, "07" * 64),
    ]
    for slug, key_hex, nonce_hex, pt_hex in cases:
        c = create_cipher(slug, key_hex, nonce_hex=nonce_hex)
        ct = c.encrypt_hex(pt_hex)
        assert c.decrypt_hex(ct) == pt_hex

    # All entries in collected.yaml verified=True and normalized attack types
    col = yaml.safe_load((KB_DIR / "benchmarks" / "collected.yaml").read_text(encoding="utf-8"))
    unver = [a for a in col.get("attacks") or [] if not a.get("verified", True)]
    assert len(unver) == 0
    assert not any(a.get("attack_type") == "linear-methodology" for a in col.get("attacks") or [])

    # Honest Tier-1 + Tier-2 >= 80% of 1,050 paper reproductions
    repros = prs.list_reproductions()
    t12 = sum(1 for r in repros if r.get("repro_tier_short") in ("Tier-1", "Tier-2"))
    assert len(repros) >= 1050
    assert (t12 / len(repros)) >= 0.80


def test_agent_83_tools_routing_and_execution(tmp_path):
    assert len(tools_lib.TOOL_SCHEMAS) >= 83
    names = {t["function"]["name"] for t in tools_lib.TOOL_SCHEMAS}
    for req in ("audit_custom_cipher", "joint_key_recovery", "render_attack_diagram", "library_extract_attacks"):
        assert req in names

    routed, groups = tools_lib.route_tool_schemas("帮我生成 PRESENT 线性 Joint CP-SAT 的 TikZ 传播图并体检自定义密码", tools_lib.TOOL_SCHEMAS)
    rnames = {t["function"]["name"] for t in routed}
    assert "cryptanalysis_solvers" in groups
    assert "audit_custom_cipher" in rnames
    assert "joint_key_recovery" in rnames
    assert "render_attack_diagram" in rnames

    conn = init_db(tmp_path / "tools83.sqlite3")
    ctx = tools_lib.ToolContext(conn=conn)
    r_diag = tools_lib.execute_tool("render_attack_diagram", {"cipher": "aes", "attack_mode": "linear_hull", "r_in": 1, "r_out": 1}, ctx)
    assert r_diag["ok"] is True
    assert r_diag["result"]["diagram_svg"].startswith("<svg")
    assert r"\begin{tikzpicture}" in r_diag["result"]["diagram_tikz"]

    r_cust = tools_lib.execute_tool("audit_custom_cipher", {"spec": "custom_arx32", "dist_rounds": 3}, ctx)
    assert r_cust["ok"] is True and r_cust["result"]["architecture"] == "arx"
    conn.close()


def test_custom_cipher_designer_all_4_architectures(tmp_path):
    for tpl_key, expected_arch in (
        ("mini32_toy_spn", "spn4"),
        ("custom_arx32", "arx"),
        ("custom_feistel32", "feistel"),
        ("custom_sbox8_aes_like", "sbox8"),
    ):
        res = cca.audit_custom_cipher(cca.CUSTOM_CIPHER_TEMPLATES[tpl_key], dist_rounds=3)
        assert res["ok"] is True
        assert res["verified"] is True
        assert res.get("architecture", "spn4") == expected_arch

    db_path = tmp_path / "des4.sqlite3"
    init_db(db_path).close()
    app = create_app(db_path=db_path)
    client = app.test_client()
    r = client.post("/api/designer/audit", json={"spec": cca.CUSTOM_CIPHER_TEMPLATES["custom_sbox8_aes_like"]})
    assert r.status_code == 200
    data = r.get_json()
    assert data["architecture"] == "sbox8"
    assert data["sbox_audit"]["nonlinearity"] == 112
    assert data["sbox_audit"]["differential_uniformity"] == 4


def test_copilot_session_resume_and_svg_ui(tmp_path, monkeypatch):
    db_path = tmp_path / "cp_resume.sqlite3"
    conn = init_db(db_path)
    sid = sessions_lib.create(conn, "Initial PRESENT analysis", provider="deepseek", model="deepseek-chat")
    sessions_lib.save(
        conn,
        sid,
        [{"role": "system", "content": "sys"}, {"role": "user", "content": "Initial PRESENT analysis"}, {"role": "assistant", "content": "Done."}],
        tokens=10,
        tool_calls=0,
        status="completed",
    )
    conn.close()

    app = create_app(db_path=db_path)
    client = app.test_client()
    r_page = client.get(f"/copilot?session_id={sid}")
    assert r_page.status_code == 200
    html = r_page.get_data(as_text=True)
    assert "active-session-pill" in html and "sanitizeSvg" in html

    # Verify session_id flows through /api/copilot/stream -> stream_copilot_request -> run_agent
    captured = {}

    def fake_run_agent(conn_arg, goal, **kwargs):
        captured["session_id"] = kwargs.get("session_id")
        captured["goal"] = goal
        return {"status": "completed", "summary": "Continued analysis", "session_id": kwargs.get("session_id") or sid, "messages": [], "model": "deepseek-chat"}

    monkeypatch.setattr(copilot_lib, "llm_status", lambda: {"configured": True, "provider": "deepseek", "model": "deepseek-chat", "profile": "deepseek_v3", "supports_prefix_cache": True})
    monkeypatch.setattr(loop_lib, "run_agent", fake_run_agent)

    r_stream = client.post("/api/copilot/stream", json={"prompt": "继续画出 5 轮 TikZ 图", "mode": "llm", "session_id": sid})
    assert r_stream.status_code == 200
    body = r_stream.get_data(as_text=True)
    assert f'"resumed_session_id": {sid}' in body
    assert captured.get("session_id") == sid


def test_experiment_21_benchmark_receipt_synced():
    jpath = ROOT / "data" / "platform_research_benchmarks.json"
    mpath = ROOT / "docs" / "platform_research_benchmarks.md"
    data = json.loads(jpath.read_text(encoding="utf-8"))
    e21 = data.get("experiment_21_wave17_19_joint_tikz_designer_356ciphers")
    assert isinstance(e21, dict)
    assert e21["all_verified"] is True
    assert e21["kb_milestone"]["ciphers"] >= 356
    assert e21["kb_milestone"]["unverified_attacks"] == 0
    assert e21["custom_cipher_designer_4arch"]["all_4arch_verified"] is True
    assert "## 实验 21：" in mpath.read_text(encoding="utf-8")
