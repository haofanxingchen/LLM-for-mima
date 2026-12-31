"""Wave-55 tests: Homepage Lifecycle Quick-Explore, /ciphers Solver Filter & Deprecated Migration Cards."""

from __future__ import annotations

import pytest

from symagent.web.app import create_app


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as cl:
        yield cl


def test_homepage_has_lifecycle_quick_explore_and_auto_analyze_cta(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "算法使用定位速览" in html
    assert "⭐ 常用" in html
    assert "🔥 热门" in html
    assert "⛔ 废弃" in html
    assert "hero-go-auto" in html
    assert "/auto-analyze" in html
    assert "/ciphers?status=deprecated" in html


def test_ciphers_page_has_solver_capability_chips_and_counts(client):
    resp = client.get("/ciphers?solver=spn_cpsat")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'id="solver-pills"' in html
    assert "可执行求解器" in html
    assert 'data-solver="spn_cpsat"' in html
    assert 'data-solver="key_recovery_stitcher"' in html
    assert 'data-solver="quantum_maxdepth"' in html
    assert "可用引擎" in html
    assert "/auto-analyze?cipher=present" in html


def test_deprecated_cipher_detail_renders_migration_card_and_solver_strip(client):
    resp = client.get("/ciphers/des")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "一键对比新旧算法" in html
    assert "/compare?c=des" in html
    assert "平台可执行分析引擎" in html
    assert "symagent auto des" in html


def test_active_cipher_detail_renders_solver_strip_without_migration_warning(client):
    resp = client.get("/ciphers/skinny")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "一键对比新旧算法" not in html
    assert "平台可执行分析引擎" in html
    assert "🧩 SPN CP-SAT" in html
    assert "🔧 TWEAKEY" in html
