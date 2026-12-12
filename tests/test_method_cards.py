from symagent import kb
from symagent.db import init_db
from symagent.research import context


def test_method_cards_ingest_and_query(tmp_path):
    conn = init_db(tmp_path / "methods.sqlite3")
    stats = kb.ingest_all(conn)
    assert stats["method_cards"] >= 15

    card = kb.get_method(conn, "differential")
    assert card is not None
    assert card["category"] == "A"
    assert card["status"] == "implemented"
    assert card["spec"]["teacher_category"] == "A"
    assert any("DDT" in str(x) for x in card["spec"]["modeling"]["constraints"])

    rows = kb.list_methods(conn, category="C")
    assert rows
    assert all(row["category"] == "C" for row in rows)


def test_method_cards_are_searchable_and_in_context(tmp_path):
    conn = init_db(tmp_path / "methods-context.sqlite3")
    kb.ingest_all(conn)

    found = kb.search(conn, "差分", limit=5)
    assert found["methods"]

    pack = context.build(conn, cipher="present", method="differential", budget_chars=20000)
    assert "方法卡" in pack["markdown"]
    assert pack["summary"]["cipher"] == "present"
    conn.close()
