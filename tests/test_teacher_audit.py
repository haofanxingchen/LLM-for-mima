from symagent import kb, teacher_audit
from symagent.db import init_db


def test_teacher_audit_builds_four_sublibrary_report(tmp_path):
    conn = init_db(tmp_path / "teacher.sqlite3")
    kb.ingest_all(conn)
    report = teacher_audit.build(conn)
    assert report["summary"]["ciphers"] >= 47
    assert report["summary"]["spec_complete"] == report["summary"]["ciphers"]
    assert report["summary"]["spec_partial"] == 0
    assert report["summary"]["method_cards"] >= 25
    assert report["literature"]["category_counts"].get("A", 0) > 0
    assert report["attacks"]["fields"]["total"] > 0
    assert report["code"]["template_categories"]
    markdown = teacher_audit.to_markdown(report)
    assert "子库一" in markdown
    assert "子库四" in markdown
    assert "P0" in markdown
    conn.close()
