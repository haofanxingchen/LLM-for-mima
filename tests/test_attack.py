import math

import pytest

from symagent import attack, kb
from symagent.db import init_db


def test_differential_estimate_matches_formula():
    est = attack.estimate_differential(
        "present", -10, key_bits=80, block_bits=64,
        guessed_key_bits=4, target_pairs=2, filter_bits=2,
        partial_cost_log2=1,
    )
    assert est.data_log2 == pytest.approx(11.0)
    assert est.time_log2 == pytest.approx(14.0)
    assert est.memory_log2 == pytest.approx(4.0)
    assert est.gain_bits == pytest.approx(66.0)
    assert est.verdict == "better_than_bruteforce"


def test_linear_estimate_uses_squared_correlation():
    est = attack.estimate_linear(
        "present", -10, key_bits=80, block_bits=64,
        guessed_key_bits=0, target_pairs=2,
    )
    assert est.data_log2 == pytest.approx(21.0)
    assert est.time_log2 == pytest.approx(21.0)


def test_estimate_rejects_invalid_probabilities():
    with pytest.raises(ValueError):
        attack.estimate_differential("present", 1, key_bits=80, block_bits=64, guessed_key_bits=0)
    with pytest.raises(ValueError):
        attack.estimate_linear("present", 1, key_bits=80, block_bits=64, guessed_key_bits=0)


def test_from_attack_record_uses_variant_metadata(tmp_path):
    conn = init_db(tmp_path / "attack.sqlite3")
    kb.ingest_all(conn)
    row = conn.execute(
        "SELECT id FROM attacks WHERE cipher_slug='lea' AND attack_type='differential'"
    ).fetchone()
    est = attack.from_attack_record(conn, row["id"])
    assert est.cipher == "lea"
    assert est.key_bits == 128
    assert est.block_bits == 128
    assert est.distinguisher_rounds == 13
    assert est.key_recovery_rounds == 1
    assert est.data_log2 == pytest.approx(math.log2(2 / 2 ** -123.02), abs=1e-3)
    conn.close()


def test_from_attack_record_rejects_non_statistical_type(tmp_path):
    conn = init_db(tmp_path / "attack2.sqlite3")
    kb.ingest_all(conn)
    row = conn.execute(
        "SELECT id FROM attacks WHERE attack_type='boomerang' LIMIT 1"
    ).fetchone()
    with pytest.raises(ValueError):
        attack.from_attack_record(conn, row["id"])
    conn.close()
