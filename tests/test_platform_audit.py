from symagent import kb, platform_audit
from symagent.db import init_db


def test_platform_audit_reports_live_capabilities(tmp_path):
    conn = init_db(tmp_path / "platform.sqlite3")
    kb.ingest_all(conn)
    report = platform_audit.build(conn)
    assert report["counts"]["ciphers"] == 43
    assert report["counts"]["analysis_ciphers"] == 43
    assert report["counts"]["structural_ciphers"] == 43
    assert report["counts"]["reduced_round_ciphers"] == 21
    assert report["counts"]["component_ciphers"] == 4
    assert report["counts"]["boundary_ciphers"] == 25
    assert report["counts"]["unbounded_ciphers"] == 18
    assert report["counts"]["empirical_ciphers"] == 0
    assert report["counts"]["planner_ciphers"] == 38
    assert report["counts"]["no_analysis"] == 0
    assert report["family_cover"] == report["target_totals"]
    assert report["attack_consistency"]["checked"] == 191
    assert report["attack_consistency"]["issues"] == []
    markdown = platform_audit.to_markdown(report)
    assert "平台能力与缺口审计" in markdown
    assert "攻击记录一致性抽查" in markdown
    assert "通用算法 IR" in markdown
    conn.close()
