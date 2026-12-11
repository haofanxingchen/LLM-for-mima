from symagent import components, kb
from symagent.db import init_db


def test_component_check_present(tmp_path):
    conn = init_db(tmp_path / "components.sqlite3")
    kb.ingest_all(conn)
    report = components.check_cipher(conn, "present")
    assert report["ok"] is True
    assert report["components"] >= 2
    kinds = {item["kind"] for item in report["results"]}
    assert "sbox" in kinds
    assert "permutation" in kinds
    conn.close()


def test_component_check_all_covers_every_cipher(tmp_path):
    conn = init_db(tmp_path / "components-all.sqlite3")
    kb.ingest_all(conn)
    report = components.check_all(conn)
    assert report["ciphers"] == 42
    assert report["components"] >= 61
    assert report["ok"] is True
    conn.close()
