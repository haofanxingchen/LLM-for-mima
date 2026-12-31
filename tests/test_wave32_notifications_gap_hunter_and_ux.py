"""Wave-32 Tests: Global Live Alert & Job Center (`notifications.py`, `/api/notifications`, header 🔔 bell),
Actionable KB & Research Gap Hunter (`/api/gaps`, `/db-audit`), `/attack-rounds` SVG Security Margin Chart
& per-row lit-review/director shortcuts, and `/compare` 1-click LaTeX table export.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import kb, notifications, projects
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_wave32_notifications_gap_hunter_and_visual_ux(tmp_path: Path):
    db_path = tmp_path / "wave32.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        # Create an active project so notifications includes it
        projects.create_project(conn, "Wave-32 测试课题", target_ciphers="ascon")

        notif = notifications.get_live_notifications(conn)
        assert notif["ok"] is True and notif["count"] >= 1
        assert any(a["kind"] == "project" for a in notif["alerts"])

        gaps = notifications.hunt_kb_and_research_gaps(conn, limit=8)
        assert gaps["ok"] is True
        assert gaps["kb_readiness_score"] >= 95.0
        assert gaps["kb_parts"]["cipher_has_standard"] == 100.0
        assert len(gaps["actionable_summary"]) == 3
    finally:
        conn.close()

    client = create_app(db_path=db_path).test_client()

    # Global 🔔 alert bell rendered in base layout
    r_home = client.get("/")
    assert r_home.status_code == 200
    h_home = r_home.get_data(as_text=True)
    assert "global-notif-toggle" in h_home and "global-notif-popover" in h_home

    # Live notifications & gap hunter REST APIs
    r_n = client.get("/api/notifications")
    assert r_n.status_code == 200 and r_n.get_json()["ok"] is True

    r_g = client.get("/api/gaps?limit=6")
    assert r_g.status_code == 200 and r_g.get_json()["ok"] is True

    # /attack-rounds SVG margin distribution chart + lit-review shortcuts
    r_ar = client.get("/attack-rounds")
    assert r_ar.status_code == 200
    h_ar = r_ar.get_data(as_text=True)
    assert "ar-margin-dist" in h_ar and "全库" in h_ar and "/lit-review" in h_ar

    # /compare 1-click Overleaf LaTeX comparison table button
    r_cmp = client.get("/compare?c=aes&c=sm4&c=ascon-aead128")
    assert r_cmp.status_code == 200
    h_cmp = r_cmp.get_data(as_text=True)
    assert "cmp-copy-latex" in h_cmp and "生成多算法综述" in h_cmp

    # /db-audit Gap Hunter card
    r_aud = client.get("/db-audit")
    assert r_aud.status_code == 200 and "gap-hunter-btn" in r_aud.get_data(as_text=True)
