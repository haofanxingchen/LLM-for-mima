"""Tests for 5-tier Cipher Lifecycle & Popularity Badges (常用 / 热门 / 废弃 / 遗留 / 学术):
SQLite schema & migration, KB ingest & FTS5 search, Web /ciphers filters, /ciphers/<slug>
deprecated warning banner, /compare, /portfolio deprecated alerts, /dossier, /playground,
Ctrl+K quick-jump, and CLI `symagent ciphers --status ...`.
"""

from __future__ import annotations

import json
from pathlib import Path

from symagent import cli, dossier, kb, lifecycle, portfolio
from symagent.db import init_db
from symagent.web.app import create_app


def test_cipher_lifecycle_badges_full_stack(tmp_path: Path, capsys):
    db_path = tmp_path / "lifecycle.sqlite3"
    conn = init_db(db_path)
    try:
        kb.ingest_all(conn)
        rows = kb.list_ciphers(conn)
        assert len(rows) >= 380

        # 1. Every single cipher has a valid 5-tier status & non-empty Chinese rationale
        valid_codes = set(lifecycle.LIFECYCLE_ORDER)
        by_slug = {r["slug"]: r for r in rows}
        for r in rows:
            assert r["lifecycle_status"] in valid_codes, f"bad status on {r['slug']}"
            assert r["lifecycle_badge"]
            assert r["lifecycle_note"]

        # Spot-check canonical classifications across all 5 tiers
        assert by_slug["aes"]["lifecycle_status"] == "common"
        assert by_slug["sm4"]["lifecycle_status"] == "common"
        assert by_slug["sha256"]["lifecycle_status"] == "common"
        assert by_slug["chacha20-poly1305"]["lifecycle_status"] == "common"

        assert by_slug["ascon-aead128"]["lifecycle_status"] == "hot"
        assert by_slug["poseidon2-babybear"]["lifecycle_status"] == "hot"
        assert by_slug["chilow"]["lifecycle_status"] == "hot"
        assert by_slug["vistrutah"]["lifecycle_status"] == "hot"

        assert by_slug["des"]["lifecycle_status"] == "deprecated"
        assert by_slug["3des"]["lifecycle_status"] == "deprecated"
        assert by_slug["md5"]["lifecycle_status"] == "deprecated"
        assert by_slug["sha1"]["lifecycle_status"] == "deprecated"
        assert by_slug["rc4"]["lifecycle_status"] == "deprecated"
        assert by_slug["aes-ocb2"]["lifecycle_status"] == "deprecated"
        assert by_slug["aes-ff3-1"]["lifecycle_status"] == "deprecated"

        assert by_slug["twofish"]["lifecycle_status"] == "legacy"
        assert by_slug["salsa20"]["lifecycle_status"] == "legacy"
        assert by_slug["lblock"]["lifecycle_status"] == "academic"

        # Balanced distribution across all 5 buckets
        summary = lifecycle.summarize_lifecycle_counts(rows)
        counts = {x["code"]: x["count"] for x in summary}
        assert counts["common"] >= 100
        assert counts["hot"] >= 60
        assert counts["deprecated"] >= 35
        assert counts["legacy"] >= 30
        assert counts["academic"] >= 30
        assert sum(counts.values()) == len(rows)

        # 2. FTS5 search finds deprecated / hot / common ciphers by Chinese tags
        s_dep = kb.search(conn, "废弃", kind="cipher", limit=15)
        assert any(item["slug"] in ("des", "md5", "sha1", "rc4", "3des") for item in s_dep.get("ciphers", []))

        # 3. Dossier & Portfolio surface lifecycle badges + deprecated alerts
        dos = dossier.generate_cipher_dossier(conn, "des", run_solvers=False)
        assert "⛔ 废弃" in dos["markdown"]

        pf = portfolio.assess_cipher_portfolio(conn, ciphers="aes,ascon-aead128,des,rc4", run_kats=False)
        assert set(pf["summary"]["deprecated_ciphers"]) == {"des", "rc4"}
        assert any("⛔ 警告" in rec for rec in pf["recommendations"])
    finally:
        conn.close()

    # 4. Web UI checks across /ciphers, /ciphers/<slug>, /compare, /portfolio, /playground, /api/quick-jump
    client = create_app(db_path=db_path).test_client()

    r_list = client.get("/ciphers?status=deprecated")
    assert r_list.status_code == 200
    html_list = r_list.get_data(as_text=True)
    assert "lifecycle-pills" in html_list
    assert "⭐ 常用" in html_list and "🔥 热门" in html_list and "⛔ 废弃" in html_list

    r_des = client.get("/ciphers/des")
    assert r_des.status_code == 200
    html_des = r_des.get_data(as_text=True)
    assert "⛔ 废弃" in html_des and "已废弃 / 禁止新部署警告" in html_des

    r_aes = client.get("/ciphers/aes")
    assert r_aes.status_code == 200
    assert "⭐ 常用" in r_aes.get_data(as_text=True)

    r_ascon = client.get("/ciphers/ascon-aead128")
    assert r_ascon.status_code == 200
    assert "🔥 热门" in r_ascon.get_data(as_text=True)

    r_cmp = client.get("/compare?c=aes&c=ascon-aead128&c=des")
    assert r_cmp.status_code == 200
    html_cmp = r_cmp.get_data(as_text=True)
    assert "使用定位与状态" in html_cmp and "⛔ 废弃" in html_cmp

    r_pf = client.get("/portfolio?ciphers=aes,des")
    assert r_pf.status_code == 200
    assert "⛔ 废弃" in r_pf.get_data(as_text=True)

    r_pg = client.get("/playground?cipher=aes")
    assert r_pg.status_code == 200
    assert "[⭐ 常用]" in r_pg.get_data(as_text=True)

    r_qj = client.get("/api/quick-jump?q=des")
    assert r_qj.status_code == 200
    qj_ciphers = [it for it in r_qj.get_json()["items"] if it["kind"] == "cipher"]
    assert any("⛔ 废弃" in it["desc"] for it in qj_ciphers)

    # 5. CLI `symagent ciphers --status deprecated --json`
    rc = cli.main(["ciphers", "--status", "deprecated", "--json"])
    assert rc == 0
    cli_rows = json.loads(capsys.readouterr().out)
    assert len(cli_rows) >= 35
    assert all(r["lifecycle_status"] == "deprecated" for r in cli_rows)
