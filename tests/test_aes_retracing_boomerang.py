from pathlib import Path

from symagent import capabilities, contracts, kb
from symagent.agent.tools import ToolContext, execute_tool
from symagent.analysis import aes_retracing_boomerang as rb
from symagent.ciphers import aes
from symagent.db import init_db, query
from symagent.research import pipeline


FIPS_KEY = "000102030405060708090a0b0c0d0e0f"
FAST_ROTATION_SEEDS = (42, 21, 33, 152)
FAST = dict(
    seed=42, max_base_pairs=1, max_friend_pairs=256,
    rotation_seeds=FAST_ROTATION_SEEDS,
)


def test_fast_5_round_aes_matches_reference():
    key = bytes.fromhex(FIPS_KEY)
    rks = aes.expand_key(key, 5)
    rng = __import__("random").Random(1)
    for i in range(10):
        p = bytes(rng.randrange(256) for _ in range(16))
        c = rb.encrypt5_roundkeys(p, rks)
        assert c == aes.encrypt_block(p, key, 5)
        assert rb.decrypt5_roundkeys(c, rks) == p


def test_retracing_boomerang_recovers_full_5_round_key():
    result = rb.retracing_boomerang_attack(rounds=5, key_hex=FIPS_KEY, **FAST)
    assert result["status"] == "recovered"
    assert result["verified"] is True
    assert result["key_matched"] is True
    assert result["rounds"] == 5 and result["total_rounds"] == 10
    assert result["recovered_key_hex"] == FIPS_KEY
    assert len(result["columns"]) == 4
    assert all(col["status"] == "recovered" for col in result["columns"])
    check = rb.verify_attack(result, expected_key_hex=FIPS_KEY)
    assert check["ok"] is True
    assert check["checks"]["reencryption_5_rounds"] is True
    assert "5/10" in result["model_boundary"]
    assert "NOT 10-round" in result["model_boundary"]
    markdown = rb.to_markdown(result)
    assert "5/10" in markdown and "retracing" in markdown.lower()


def test_retracing_boomerang_verification_rejects_tampering():
    result = rb.retracing_boomerang_attack(rounds=5, key_hex=FIPS_KEY, **FAST)
    bad = dict(result)
    bad["check_ciphertext_hex"] = "00" * 16
    assert rb.verify_attack(bad)["ok"] is False
    bad2 = dict(result)
    bad2["total_rounds"] = 5
    assert rb.verify_attack(bad2)["ok"] is False


def test_retracing_boomerang_pipeline_replay_and_contract(tmp_path):
    conn = init_db(tmp_path / "aes_retracing.sqlite3")
    kb.ingest_all(conn)
    assert capabilities.find("aes", "retracing-boomerang", "retracing-boomerang-yoyo")
    exp = pipeline.run_experiment(
        conn, "aes", "retracing-boomerang", max_rounds=5,
        config_extra={"key_hex": FIPS_KEY, **FAST},
    )
    assert exp["status"] == "completed"
    best = exp["best_result"]
    assert best["verified"] is True and best["key_matched"] is True
    assert best["rounds"] == 5 and best["total_rounds"] == 10
    assert best["recovered_key_hex"] == FIPS_KEY
    runs = query(conn, "SELECT * FROM runs WHERE experiment_id=?", (exp["id"],))
    assert len(runs) == 1 and runs[0]["round_index"] == 5
    metrics = {r["metric"]: r["value"] for r in query(
        conn, "SELECT metric,value FROM results WHERE experiment_id=?", (exp["id"],),
    )}
    assert metrics["rounds"] == 5.0 and metrics["recovered_key_bytes"] == 16.0
    evidence_rows = query(conn, "SELECT * FROM evidence WHERE experiment_id=?", (exp["id"],))
    assert evidence_rows and evidence_rows[0]["kind"] == "experiment_bundle"
    replay = pipeline.replay_experiment(conn, str(exp["id"]))
    assert replay["best_result"]["recovered_key_hex"] == FIPS_KEY
    repro = pipeline.reproduction_check(conn, str(exp["id"]))
    assert repro["ok"] is True and repro["mismatches"] == []
    check = contracts.check_experiment(conn, str(exp["id"]))
    assert check["contract"]["claim_type"] == "reduced-round-key-recovery"
    assert check["ok"] is True
    assert check["verdict"] == "pass"
    assert check["unsupported_phrases"] == []
    assert any("5/10" in claim and "reduced-round" in claim for claim in check["allowed_claims"])
    report = Path(exp["report_path"])
    report.write_text(
        report.read_text(encoding="utf-8") + "\n本实验完成了完整 10 轮 AES 破解。\n",
        encoding="utf-8",
    )
    bad = contracts.check_experiment(conn, str(exp["id"]))
    assert bad["ok"] is False
    assert bad["unsupported_phrases"]
    conn.close()


def test_retracing_boomerang_agent_tool_non_record_path():
    ctx = ToolContext(conn=None, workspace=Path("."))
    result = execute_tool(
        "aes_attack",
        {"mode": "retracing", "rounds": 5, "key": FIPS_KEY,
         "seed": 42, "max_base_pairs": 1, "max_friend_pairs": 256,
         "rotation_seeds": list(FAST_ROTATION_SEEDS)},
        ctx,
    )
    assert result["ok"] is True
    assert result["result"]["recovered_key_hex"] == FIPS_KEY
    blocked = execute_tool(
        "aes_attack", {"mode": "retracing", "variant": "AES-256", "rounds": 5}, ctx,
    )
    assert blocked["ok"] is False
