from symagent import kb, kb_report
from symagent.db import init_db


def test_kb_report_builds_field_matrix(tmp_path):
    conn = init_db(tmp_path / "kb-report.sqlite3")
    kb.ingest_all(conn)
    report = kb_report.build(conn)
    assert len(report["ciphers"]) >= 10
    assert report["attack_fields"]["total"] > 0
    assert report["attack_fields"]["with_source"] == report["attack_fields"]["total"]
    assert "with_access_model" in report["attack_fields"]
    assert "with_balanced_bits" in report["attack_fields"]
    assert report["paper_fields"]["total"] > 0
    markdown = kb_report.to_markdown(report)
    assert "# 知识库字段完整性报告" in markdown
    assert "攻击记录字段" in markdown
    conn.close()
