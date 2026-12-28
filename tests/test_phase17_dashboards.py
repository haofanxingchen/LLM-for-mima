"""Phase 17 integration tests: /sbox-explorer, /benchmarks-report, and 7-Experiment Benchmark Suite."""

from __future__ import annotations

from pathlib import Path

from symagent.web.app import create_app


ROOT = Path(__file__).resolve().parents[1]


def test_sbox_explorer_page_and_api(tmp_path):
    app = create_app(db_path=tmp_path / "test_p17.sqlite3")
    client = app.test_client()

    r_html = client.get("/sbox-explorer")
    assert r_html.status_code == 200
    body = r_html.get_data(as_text=True)
    assert "Anubis" in body
    assert "SAFER" in body
    assert "Tip5" in body
    assert "tab-sbox8" in body
    assert "tab-sbox4" in body
    assert "tab-mds" in body

    r_json = client.get("/api/sbox-explorer.json")
    assert r_json.status_code == 200
    data = r_json.get_json()
    assert data["sbox8"]["count"] >= 24
    assert len(data["sbox4"]) >= 28
    assert data["wide_trail"]["count"] >= 12
    assert data["wide_trail"]["all_verified"] is True
    assert data["opt8_count"] >= 8
    assert data["inv8_count"] >= 2


def test_benchmarks_report_page_and_api_7_experiments(tmp_path):
    app = create_app(db_path=tmp_path / "test_p17_bench.sqlite3")
    client = app.test_client()

    r_html = client.get("/benchmarks-report")
    assert r_html.status_code == 200
    body = r_html.get_data(as_text=True)
    assert "exp1" in body and "exp6" in body and "exp7" in body
    assert "Wave 3" in body

    r_json = client.get("/api/benchmarks-report.json")
    assert r_json.status_code == 200
    rep = r_json.get_json()
    assert rep["experiment_1_spn_hull"]["diff_spn_count"] >= 20
    assert rep["experiment_3_rebound_18spn"]["count"] >= 20
    assert rep["experiment_4_sbox8_matrix"]["count"] >= 24
    assert rep["experiment_6_wave2_engines"]["wide_trail"]["count"] >= 12
    assert rep["experiment_6_wave2_engines"]["all_verified"] is True
    assert rep["experiment_7_wave3_engines"]["all_verified"] is True
    assert rep["experiment_8_tweakey_and_arx_dl"]["all_verified"] is True

    md_text = (ROOT / "docs" / "platform_research_benchmarks.md").read_text(encoding="utf-8")
    assert "## 实验 7：" in md_text and "## 实验 8：" in md_text
    assert "`None`" not in md_text
