"""Wave-40 Tests: Interactive Family x Attack Method Security Heatmap (`/heatmap`,
`/api/heatmap`, `.csv`, `.tex`) and Live Dynamic `live_counts` Template Injection
(eliminating stale hardcoded 356/691/24 counts across Web templates).
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import heatmap, kb
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_wave40_security_heatmap_and_live_template_counts(tmp_path: Path):
    db_path = tmp_path / "wave40.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        rep = heatmap.build_security_heatmap(conn)
        assert rep["ok"] is True
        assert rep["total_ciphers"] >= 372
        assert rep["total_verified_attacks"] >= 784
        assert len(rep["buckets"]) == 10
        assert len(rep["matrix"]) >= 6

        csv_txt = heatmap.to_csv(rep)
        assert "family,ciphers,differential" in csv_txt

        tex = heatmap.to_latex_table(rep)
        assert "\\begin{table*}" in tex and "\\toprule" in tex
    finally:
        conn.close()

    client = create_app(db_path=db_path).test_client()
    live_c = str(client.get("/api/heatmap").get_json()["total_ciphers"])
    assert int(live_c) >= 372

    r_hm = client.get("/heatmap")
    assert r_hm.status_code == 200
    hm_html = r_hm.get_data(as_text=True)
    assert "security-heatmap-table" in hm_html and live_c in hm_html

    assert "family,ciphers" in client.get("/api/heatmap.csv").get_data(as_text=True)
    assert "\\begin{table*}" in client.get("/api/heatmap.tex").get_data(as_text=True)

    # Confirm live_counts eliminated stale 356 / 691 copy across main pages
    for route in ("/", "/director", "/research-gate"):
        html = client.get(route).get_data(as_text=True)
        assert "356 算法" not in html, f"stale '356 算法' found in {route}"
        assert "691" not in html, f"stale '691' found in {route}"
        assert live_c in html, f"live cipher count ({live_c}) missing from {route}"
