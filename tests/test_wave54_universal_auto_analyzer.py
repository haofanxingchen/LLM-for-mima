"""Wave-54 tests: Universal One-Click Auto-Analyzer (/auto-analyze & auto_analyze_cipher)."""

from __future__ import annotations

import pytest

from symagent import db, kb_dispatch
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def conn():
    c = db.init_db()
    kb_dispatch.ensure_action_index(c)
    yield c
    c.close()


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as cl:
        yield cl


def test_auto_analyze_chinese_alias_quick_and_standard(conn):
    rep = kb_dispatch.auto_analyze_cipher(conn, "国密SM4", depth="standard")
    assert rep["ok"] is True
    assert rep["cipher"]["slug"] == "sm4"
    assert rep["resolved"]["match_type"] == "alias"
    assert rep["kat_summary"]["ok"] is True
    assert rep["playground_summary"]["ok"] is True
    assert rep["playground_summary"]["sweep_mean_pct"] is not None
    assert "kat_verify" in rep["engines_executed"]
    assert "playground_avalanche" in rep["engines_executed"]
    assert "SM4" in rep["markdown"]
    assert rep["migration"] is None


def test_auto_analyze_deprecated_triggers_critical_verdict_and_migration(conn):
    rep = kb_dispatch.auto_analyze_cipher(conn, "Triple-DES", depth="quick")
    assert rep["ok"] is True
    assert rep["cipher"]["slug"] == "3des"
    assert rep["verdict"]["risk_level"] == "critical"
    assert rep["migration"] is not None
    assert rep["migration"]["needs_migration"] is True
    assert len(rep["migration"]["recommendations"]) >= 2
    assert "迁移替代建议" in rep["markdown"]


def test_auto_analyze_deep_runs_tweakey_and_spn_solvers(conn):
    rep = kb_dispatch.auto_analyze_cipher(conn, "SKINNY-128-128", depth="deep")
    assert rep["ok"] is True
    assert rep["cipher"]["slug"] == "skinny"
    assert "tweakey_cpsat" in rep["engines_executed"]
    assert rep["extra_solvers"]["tweakey"]["min_active_sboxes"] >= 1


def test_auto_analyze_unknown_returns_candidates(conn):
    rep = kb_dispatch.auto_analyze_cipher(conn, "presnt", depth="quick")
    assert rep["ok"] is False
    assert any(c["slug"] == "present" for c in rep["candidates"])


def test_wave54_web_page_and_api(client):
    r_page = client.get("/auto-analyze?cipher=sm4")
    assert r_page.status_code == 200
    body = r_page.get_data(as_text=True)
    assert "一键全自动密码分析工作台" in body

    r_api = client.post("/api/auto-analyze", json={"cipher": "FIPS 197", "depth": "quick"})
    assert r_api.status_code == 200
    data = r_api.get_json()
    assert data["ok"] is True
    assert data["cipher"]["slug"] == "aes"
    assert data["kat_summary"]["ok"] is True

    r_detail = client.get("/ciphers/sm4")
    assert r_detail.status_code == 200
    assert "/auto-analyze?cipher=sm4" in r_detail.get_data(as_text=True)
