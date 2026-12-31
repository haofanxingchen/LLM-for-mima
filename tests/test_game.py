import pytest

from symagent import evidence, game
from symagent.db import init_db


KEY = "00" * 16


@pytest.fixture(autouse=True)
def _inproc_controller(monkeypatch):
    monkeypatch.setenv("SYMAGENT_GAME_INPROC", "1")
    from symagent import game_controller

    game_controller.STATE = game_controller.ControllerState()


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


def test_tkr_scaled_key_game(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    key = "11" * 16
    session = game.start(conn, game_type="tkr", cipher="gift", rounds=4,
                         key_bits=16, query_budget=5, key_hex=key)
    assert session["game_type"] == "tkr"
    assert "key_hex" not in session
    result = game.submit_key(conn, session["id"], key)
    assert result["won"] is True

    present_key = "22" * 10
    present = game.start(conn, game_type="tkr", cipher="present", rounds=3,
                         key_bits=16, key_hex=present_key)
    assert game.submit_key(conn, present["id"], present_key)["won"] is True

    speck_key = "33" * 8
    speck = game.start(conn, game_type="tkr", cipher="speck", variant="SPECK32/64",
                       rounds=3, key_bits=16, key_hex=speck_key)
    assert game.submit_key(conn, speck["id"], speck_key)["won"] is True
    conn.close()


def test_present_and_speck_oracles(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    present = game.start(conn, cipher="present", rounds=2, key_hex="00" * 10,
                         query_budget=2, samples=1000)
    answer = game.query_oracle(conn, present["id"], "00" * 8)
    assert len(answer["ciphertext_hex"]) == 16

    speck = game.start(conn, cipher="speck", variant="SPECK32/64", rounds=3,
                       key_hex="00" * 8, query_budget=2, samples=1000)
    answer = game.query_oracle(conn, speck["id"], "00" * 4)
    assert len(answer["ciphertext_hex"]) == 8
    conn.close()


def test_ind_cpa_protocol(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    session = game.start(conn, game_type="ind-cpa", cipher="gift", rounds=1,
                         trials=2, query_budget=5, key_hex=KEY)
    for bit in (0, 1):
        challenge = game.challenge(conn, session["id"], "00" * 8, "11" * 8)
        assert len(challenge["ciphertext_hex"]) == 16
        result = game.guess(conn, session["id"], bit)
        assert result["trial"] == bit + 1
    assert result["status"] in ("won", "lost")
    conn.close()


def test_replay_uses_fresh_sessions(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    session = _start(conn)
    game.submit(conn, session["id"], "000000000fc00000", "0000044002000110",
                samples=30000, seed=1)
    report = game.replay(conn, session["id"], trials=1, samples=30000, seed=2)
    assert report["trials"] == 1
    assert report["wins"] in (0, 1)
    assert len(report["outcomes"]) == 1
    assert report["evidence_id"]
    conn.close()


def test_http_controller_token_is_enforced(tmp_path, monkeypatch):
    import threading

    import requests

    from symagent import game_controller

    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    monkeypatch.delenv("SYMAGENT_GAME_INPROC", raising=False)
    server = game_controller.make_server(port=0, token="secret-token")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setenv("SYMAGENT_GAME_URL", url)
    monkeypatch.setenv("SYMAGENT_GAME_TOKEN", "secret-token")
    conn = init_db(":memory:")
    try:
        session = _start(conn)
        assert session["id"] == 1
        assert requests.get(f"{url}/sessions", timeout=2, proxies={"http": None, "https": None}).status_code == 401
        assert requests.get(
            f"{url}/sessions", headers={"X-Game-Token": "secret-token"}, timeout=2, proxies={"http": None, "https": None}
        ).status_code == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        conn.close()


def test_http_controller_roundtrip(tmp_path, monkeypatch):
    import threading

    from symagent import game_controller

    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    monkeypatch.delenv("SYMAGENT_GAME_INPROC", raising=False)
    server = game_controller.make_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("SYMAGENT_GAME_URL", f"http://127.0.0.1:{server.server_address[1]}")
    conn = init_db(":memory:")
    try:
        session = _start(conn)
        answer = game.query_oracle(conn, session["id"], "0000000000000000")
        assert len(answer["ciphertext_hex"]) == 16
        result = game.submit(conn, session["id"], "000000000fc00000",
                             "0000044002000110", samples=30000, seed=3)
        assert result["won"] is True
        assert game.controller_status()["ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        conn.close()
