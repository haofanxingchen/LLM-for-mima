from symagent import kb
from symagent.db import init_db
from symagent.research import context


def _conn(tmp_path):
    conn = init_db(tmp_path / "context.sqlite3")
    kb.ingest_all(conn)
    return conn


def test_context_pack_contains_core_sections(tmp_path):
    conn = _conn(tmp_path)
    pack = context.build(conn, cipher="sm4", method="differential", budget_chars=12000)
    keys = {section["key"] for section in pack["sections"]}
    assert {"task", "cipher", "benchmarks", "gap", "contract"}.issubset(keys)
    assert "SM4" in pack["markdown"]
    assert "声明契约" in pack["markdown"]
    assert pack["char_count"] <= pack["budget_chars"]
    assert pack["summary"]["implemented_count"] >= 1
    conn.close()


def test_context_infers_cipher_from_goal(tmp_path):
    conn = _conn(tmp_path)
    pack = context.build(conn, goal="寻找 SM4 5 轮差分聚类的空白", budget_chars=8000)
    assert pack["cipher"] == "sm4"
    assert "SM4" in pack["markdown"]
    conn.close()


def test_context_budget_truncates_without_crashing(tmp_path):
    conn = _conn(tmp_path)
    pack = context.build(conn, cipher="present", method="linear", budget_chars=3000)
    assert pack["ok"] is True
    assert pack["char_count"] <= pack["budget_chars"]
    assert any(section["truncated"] for section in pack["sections"])
    conn.close()


def test_context_open_goal_returns_overview(tmp_path):
    conn = _conn(tmp_path)
    pack = context.build(conn, goal="平台目前最值得补的方向", budget_chars=5000)
    assert pack["ok"] is True
    assert "任务与能力边界" in pack["markdown"]
    assert "缺口雷达" in pack["markdown"]
    conn.close()
