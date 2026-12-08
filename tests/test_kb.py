from symagent import kb
from symagent.db import init_db


def test_ingest_and_query(tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    stats = kb.ingest_all(conn)
    assert stats["ciphers"] >= 10
    assert stats["papers"] >= 20
    assert stats["tasks"] >= 20

    present = kb.get_cipher(conn, "present")
    assert present is not None
    assert present["block_bits"] == 64
    assert any(tv["ciphertext_hex"] == "5579c1387b228445" for tv in present["test_vectors"])
    assert any(c["kind"] == "sbox" for c in present["components"])

    found = kb.search(conn, "PRESENT")
    assert found["ciphers"]
    assert found["papers"]


def test_stats(tmp_path):
    conn = init_db(tmp_path / "test2.sqlite3")
    kb.ingest_all(conn)
    s = kb.stats(conn)
    assert s["ciphers"] > 0
    assert s["papers"] > 0
    assert s["tasks"] > 0
