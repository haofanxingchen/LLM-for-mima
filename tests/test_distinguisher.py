from symagent import discovery, distinguisher, evidence
from symagent.db import init_db
from symagent.research import pipeline


def test_present_one_round_differential_is_confirmed():
    result = distinguisher.evaluate_differential(
        "present",
        input_diff="0b00000000000000",
        output_diff="4000000000000000",
        rounds=1,
        samples=4000,
        seed=7,
    )
    assert result["ok"] is True
    assert result["kind"] == "differential"
    assert result["hits"] > 0
    assert result["verdict"] == "distinguisher_confirmed"
    assert result["confirmed"] is True
    # The known one-round trail has p=2^-2; sampling noise is allowed.
    assert abs(result["probability_log2"] + 2.0) < 0.35


def test_present_linear_evaluator_returns_correlation():
    result = distinguisher.evaluate_linear(
        "present",
        input_mask="00b0000000000000",
        output_mask="2000000000000000",
        rounds=1,
        samples=4000,
        seed=7,
    )
    assert result["ok"] is True
    assert result["kind"] == "linear"
    assert result["abs_correlation"] > 0.3
    assert result["confirmed"] is True


def test_zero_signal_is_not_confirmed():
    # A random-looking differential on one round should not be confirmed.
    result = distinguisher.evaluate_differential(
        "present",
        input_diff="0000000000000001",
        output_diff="0000000000000002",
        rounds=1,
        samples=2000,
        seed=11,
    )
    assert result["verdict"] in ("no_signal", "inconclusive_low_data")
    assert result["confirmed"] is False


def test_discovery_loop_records_search_and_statistical_experiments(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    monkeypatch.setattr(pipeline, "DATA_DIR", data_dir)
    monkeypatch.setattr(discovery, "DATA_DIR", data_dir)
    monkeypatch.setattr(evidence, "DATA_DIR", data_dir)
    conn = init_db(tmp_path / "discovery.sqlite3")
    result = discovery.run(
        conn, "present", method="differential", max_rounds=1,
        samples=1000, timeout=20, seed=3,
    )
    assert result["ok"] is True
    assert result["rounds"] == 1
    assert result["verdict"] == "distinguisher_confirmed"
    assert result["search_experiment"]["slug"]
    assert result["statistical_experiment"]["slug"]
    assert conn.execute("SELECT COUNT(*) FROM experiments").fetchone()[0] == 2
    conn.close()
