from symagent import health, kb
from symagent.db import init_db


def test_health_report_separates_validation_and_vectors(tmp_path):
    conn = init_db(tmp_path / "health.sqlite3")
    kb.ingest_all(conn)
    data = health.report(conn)
    assert data["validation"]["errors"] == 0
    assert data["validation"]["warnings"] > 0
    assert not any(group["area"] == "ciphers" for group in data["validation"]["groups"])
    assert any(group["area"] == "standards" for group in data["validation"]["groups"])
    counts = data["vectors"]["counts"]
    assert counts["ciphers"] == 42
    assert counts["implemented"] == 42
    assert counts["vectors"] >= 110
    assert counts["verified_vectors"] == counts["vectors"]
    assert data["vectors"]["unimplemented"] == []
    alzette = next(c for c in data["vectors"]["ciphers"] if c["slug"] == "alzette")
    assert alzette["status"] == "verified"
    present = next(c for c in data["vectors"]["ciphers"] if c["slug"] == "present")
    assert present["status"] == "verified"
    markdown = health.to_markdown(data)
    assert "验证与覆盖报告" in markdown
    assert "`present`" in markdown

    verification = health.verify_vectors(conn)
    assert verification["ok"] is True
    assert verification["total"] == counts["vectors"]
    assert verification["passed"] == counts["vectors"]
    assert verification["failed"] == 0
    conn.close()
