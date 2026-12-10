import sqlite3

from symagent import db_audit, kb
from symagent.db import init_db


def test_db_audit_clean_and_duplicate_detection(tmp_path):
    conn = init_db(tmp_path / "audit.sqlite3")
    kb.ingest_all(conn)
    assert db_audit.audit(conn)["fts"]["ok"] is True
    conn.execute(
        "INSERT INTO papers (slug,title,year,category,status) VALUES (?,?,?,?,?)",
        ("dup-paper", "Synthetic Duplicate", 2026, "1.1", "indexed"),
    )
    conn.execute(
        "INSERT INTO papers (slug,title,year,category,status) VALUES (?,?,?,?,?)",
        ("dup-paper-2", "Synthetic Duplicate", 2026, "1.1", "indexed"),
    )
    conn.execute(
        "INSERT INTO attacks (cipher_slug,attack_type,rounds_broken,source_slug) "
        "VALUES ('present','differential',2,'dup-paper')"
    )
    conn.execute(
        "INSERT INTO attacks (cipher_slug,attack_type,rounds_broken,source_slug) "
        "VALUES ('present','differential',2,'dup-paper-2')"
    )
    conn.commit()
    report = db_audit.audit(conn)
    assert report["db"]["integrity"] == "ok"
    assert report["fts"]["ok"] is False
    assert any(i["code"] == "fts_count" for i in report["issues"])
    assert not report["indexes"]["missing"]
    assert report["duplicates"]["papers"]["title_groups_count"] >= 1
    assert report["duplicates"]["attacks"]["overlap_groups_count"] >= 1
    assert any(i["code"] == "paper_title_duplicates" for i in report["issues"])
    markdown = db_audit.to_markdown(report)
    assert "Synthetic Duplicate" in markdown
    conn.close()


def test_db_audit_safe_fixes_and_backup(tmp_path):
    conn = init_db(tmp_path / "maintenance.sqlite3")
    conn.execute(
        "INSERT INTO experiments (slug,name,cipher_slug,status,started_at) "
        "VALUES ('stale','Stale','present','running','2020-01-01T00:00:00+00:00')"
    )
    conn.commit()
    fixed = db_audit.apply_safe_fixes(conn, fix_stale=True, fix_fts=False, optimize=True)
    assert fixed["schema"] is True
    assert fixed["stale"] == 1
    status = conn.execute("SELECT status FROM experiments WHERE slug='stale'").fetchone()[0]
    assert status == "abandoned"

    out = tmp_path / "backup.sqlite3"
    result = db_audit.backup(conn, str(out))
    assert out.exists()
    assert result["size_bytes"] > 0
    copy = sqlite3.connect(str(out))
    assert copy.execute("SELECT COUNT(*) FROM experiments").fetchone()[0] == 1
    copy.close()
    conn.close()
