from symagent import kb, platform_audit
from symagent.db import init_db


def test_platform_audit_reports_live_capabilities(tmp_path):
    conn = init_db(tmp_path / "platform.sqlite3")
    kb.ingest_all(conn)
    report = platform_audit.build(conn)
    assert report["counts"]["ciphers"] >= 47
    assert report["counts"]["analysis_ciphers"] == report["counts"]["ciphers"]
    assert report["counts"]["no_analysis"] == 0
    assert report["attack_consistency"]["checked"] >= 192
    assert report["attack_consistency"]["issues"] == []
    markdown = platform_audit.to_markdown(report)
    assert "平台能力与缺口审计" in markdown
    assert "攻击记录一致性抽查" in markdown
    assert "通用算法 IR" in markdown
    conn.close()
