import pytest

from symagent import evidence, game
from symagent.db import init_db


KEY = "00" * 16


def _start(conn, **kwargs):
    return game.start(
        conn, cipher="gift", rounds=4, threshold_log2=-16.0,
        query_budget=10, samples=30000, key_hex=KEY, **kwargs
    )


def test_game_oracle_and_known_trail_win(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    session = _start(conn)
    assert "key_hex" not in session
    assert session["status"] == "open"

    answer = game.query_oracle(conn, session["id"], "0000000000000000")
    assert len(answer["ciphertext_hex"]) == 16
    assert answer["queries_used"] == 1

    result = game.submit(
        conn, session["id"],
        "000000000fc00000", "0000044002000110",
        samples=30000, seed=123,
    )
    assert result["won"] is True, result
    assert result["ci_low_log2"] > -16.0
    assert result["status"] == "won"
    shown = game.get_session(conn, session["id"])
    assert shown["status"] == "won"
    assert "key_hex" not in shown
    conn.close()


def test_game_wrong_trail_loses_and_budget_is_enforced(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    session = game.start(conn, rounds=4, threshold_log2=-16.0,
                         query_budget=1, samples=5000, key_hex=KEY)
    game.query_oracle(conn, session["id"], "0000000000000000")
    with pytest.raises(ValueError):
        game.query_oracle(conn, session["id"], "0000000000000001")

    result = game.submit(
        conn, session["id"],
        "0000000000000001", "0000000000000001",
        samples=5000, seed=7,
    )
    assert result["won"] is False
    assert result["status"] == "lost"
    conn.close()


def test_game_list_and_markdown(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    session = _start(conn)
    rows = game.list_sessions(conn)
    assert rows and rows[0]["id"] == session["id"]
    markdown = game.to_markdown(rows[0])
    assert "差分区分器挑战" in markdown
    assert "不是生产安全 oracle" in markdown
    conn.close()
