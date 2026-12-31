"""Wave-50 Tests: DeepSeek Budget Simulator UI (/usage & /settings & /api/usage/simulate),
Enhanced /compare Matrix Links & Presets, Live /scorecard Dashboard + 1-Click Baseline Pilot.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import kb
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def _copy_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "wave50.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        init_db(db_path).close()
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)
        conn.close()
    return db_path


def test_wave50_deepseek_simulator_compare_and_live_scorecard(tmp_path: Path):
    db_path = _copy_db(tmp_path)
    client = create_app(db_path=db_path).test_client()

    # 1. Interactive DeepSeek Cost Simulator API + /usage + /settings
    r_sim = client.get("/api/usage/simulate?model=deepseek-chat&researchers=6&rounds=4&cache_hit_rate=0.7")
    assert r_sim.status_code == 200
    sim = r_sim.get_json()
    assert sim["ok"] is True
    assert sim["estimate"]["model"] == "deepseek-chat"
    assert sim["estimate"]["researchers"] == 6
    assert sim["estimate"]["estimated_cost_usd"] < sim["estimate"]["uncached_cost_usd"]
    assert sim["comparison"]["model"] == "deepseek-reasoner"

    r_usage = client.get("/usage")
    assert r_usage.status_code == 200
    u_html = r_usage.get_data(as_text=True)
    assert "sim-model" in u_html and "/api/usage/simulate" in u_html

    r_set = client.get("/settings")
    assert r_set.status_code == 200
    s_html = r_set.get_data(as_text=True)
    assert "settings-budget-box" in s_html and "88 工具动态意图路由" not in s_html

    # 2. Upgraded /compare page with /portfolio & /playground links & 2025-2026 preset
    r_cmp = client.get("/compare?c=chilow&c=chichi&c=vistrutah&c=qarmav2-128")
    assert r_cmp.status_code == 200
    c_html = r_cmp.get_data(as_text=True)
    assert "/portfolio?ciphers=" in c_html
    assert "/playground?cipher=" in c_html
    assert "一键快捷分析" in c_html

    # 3. Live /scorecard dashboard + Quick-Jump + 1-click quick baseline experiment lighting up Evidence!
    r_sc = client.get("/scorecard")
    assert r_sc.status_code == 200
    sc_html = r_sc.get_data(as_text=True)
    assert "sc-quick-baseline-btn" in sc_html
    assert "100.0%" in sc_html

    r_base = client.post("/api/scorecard/quick-baseline")
    assert r_base.status_code == 200
    bjs = r_base.get_json()
    assert bjs["ok"] is True
    assert bjs["experiment_id"] > 0
    assert bjs["scores"]["sub_scores"]["kb"] == 100.0
    assert bjs["scores"]["sub_scores"]["evidence"] > 0.0

    r_qj = client.get("/api/quick-jump?q=scorecard")
    assert r_qj.status_code == 200
    assert any(it["url"] == "/scorecard" for it in r_qj.get_json()["items"])
