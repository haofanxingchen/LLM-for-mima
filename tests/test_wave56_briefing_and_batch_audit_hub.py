"""Wave-56 tests: Automated Daily Research Briefing & Batch Cipher Compliance Audit Hub."""

from __future__ import annotations

import pytest

from symagent import automation_hub, db
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def conn():
    c = db.init_db()
    yield c
    c.close()


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as cl:
        yield cl


def test_generate_daily_briefing_structure_and_markdown(conn):
    b = automation_hub.generate_daily_briefing(conn, top_gaps=6, deprecated_sample=8)
    assert b["ok"] is True
    assert b["kb_health"]["ciphers"] >= 380
    assert b["kb_health"]["action_index_count"] == b["kb_health"]["ciphers"]
    assert b["kb_health"]["solver_engines"] == 12
    assert len(b["hot_research_opportunities"]) == 6
    assert len(b["deprecated_watchlist"]) == 8
    assert b["lifecycle_counts"]["deprecated"] >= 40
    assert "每日自动科研与安全合规简报" in b["markdown"]
    assert "废弃算法排查与推荐迁移清单" in b["markdown"]


def test_batch_audit_custom_aliases_and_exports(conn):
    rep = automation_hub.run_batch_cipher_audit(
        conn,
        ciphers=["国密SM4", "FIPS 197", "SP 800-232", "Triple-DES", "MD5", "RC4"],
        limit=10,
    )
    assert rep["ok"] is True
    assert rep["summary"]["total"] == 6
    assert rep["summary"]["kat_passed"] == 6
    assert rep["summary"]["deprecated_count"] == 3
    assert rep["summary"]["compliance_passed"] == 3
    by_slug = {it["slug"]: it for it in rep["items"]}
    assert by_slug["sm4"]["compliance"] == "pass"
    assert by_slug["3des"]["compliance"] == "fail_deprecated"
    assert by_slug["md5"]["recommended_replacement"] != ""

    csv_txt = automation_hub.to_batch_csv(rep)
    assert "slug,name,family,lifecycle_status" in csv_txt
    assert "sm4," in csv_txt
    assert "md5," in csv_txt
    assert "批量密码算法合规与雪崩审计报告" in rep["markdown"]


def test_batch_audit_portfolio_preset(conn):
    rep = automation_hub.run_batch_cipher_audit(conn, portfolio_id="china-gm", limit=15)
    assert rep["ok"] is True
    assert rep["summary"]["total"] >= 4
    assert rep["summary"]["kat_passed"] == rep["summary"]["total"]
    assert rep["summary"]["deprecated_count"] == 0


def test_wave56_web_briefing_and_batch_audit_endpoints(client):
    r_page = client.get("/briefing")
    assert r_page.status_code == 200
    html = r_page.get_data(as_text=True)
    assert "每日自动科研简报" in html
    assert "一键批量算法合规与雪崩审计器" in html

    r_json = client.get("/api/briefing")
    assert r_json.status_code == 200
    assert r_json.get_json()["ok"] is True

    r_md = client.get("/api/briefing.md")
    assert r_md.status_code == 200
    assert "SymAgent 每日自动科研与安全合规简报" in r_md.get_data(as_text=True)

    r_ba = client.post("/api/batch-audit", json={"ciphers": "国密SM4, Triple-DES, MD5"})
    assert r_ba.status_code == 200
    ba = r_ba.get_json()
    assert ba["summary"]["total"] == 3
    assert ba["summary"]["deprecated_count"] == 2

    r_csv = client.post("/api/batch-audit.csv", json={"portfolio_id": "china-gm"})
    assert r_csv.status_code == 200
    assert "sm4" in r_csv.get_data(as_text=True)
