import random
from pathlib import Path

import pytest

from symagent import capabilities, components, contracts, kb, skills
from symagent.agent.tools import ToolContext, execute_tool
from symagent.analysis import aes_integral
from symagent.analysis.registry import run_search
from symagent.ciphers import aes
from symagent.ciphers.aes import AesReducedCipher
from symagent.db import init_db, query
from symagent.research import pipeline


FIPS_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
FIPS_PT = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS_CT = "69c4e0d86a7b0430d8cdb78070b4c55a"


def test_pure_python_aes_matches_fips_and_roundtrips():
    assert aes.encrypt_block(FIPS_PT, FIPS_KEY, 10).hex() == FIPS_CT
    assert aes.decrypt_block(bytes.fromhex(FIPS_CT), FIPS_KEY, 10) == FIPS_PT
    assert aes.encrypt_block(bytes(16), bytes(16), 10).hex() == "66e94bd4ef8a2c3b884cfa59ca342b2e"

    rng = random.Random(2026)
    for rounds in range(1, 11):
        key = bytes(rng.randrange(256) for _ in range(16))
        block = bytes(rng.randrange(256) for _ in range(16))
        round_keys = aes.expand_key_128(key, rounds)
        assert aes.invert_key_schedule_128(round_keys[-1], rounds) == key
        for final_mixcolumns in (False, True):
            ct = aes.encrypt_block(block, key, rounds, final_mixcolumns=final_mixcolumns)
            assert aes.decrypt_block(ct, key, rounds, final_mixcolumns=final_mixcolumns) == block
            cipher = AesReducedCipher(key, rounds, final_mixcolumns=final_mixcolumns)
            assert cipher.encrypt_block(block) == ct
            assert cipher.decrypt_block(ct) == block


def test_pure_python_aes192_aes256_fips_and_roundtrips():
    cases = [
        ("000102030405060708090a0b0c0d0e0f1011121314151617",
         "dda97ca4864cdfe06eaf70a0ec0d7191"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "8ea2b7ca516745bfeafc49904b496089"),
    ]
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    for key_hex, expected in cases:
        key = bytes.fromhex(key_hex)
        ct = aes.encrypt_block(pt, key)
        assert ct.hex() == expected
        assert aes.decrypt_block(ct, key) == pt
        rng = random.Random(len(key))
        for rounds in range(1, aes.default_rounds(len(key)) + 1):
            block = bytes(rng.randrange(256) for _ in range(16))
            for final_mixcolumns in (False, True):
                c = aes.encrypt_block(block, key, rounds, final_mixcolumns=final_mixcolumns)
                assert aes.decrypt_block(c, key, rounds, final_mixcolumns=final_mixcolumns) == block
                cipher = AesReducedCipher(key, rounds, final_mixcolumns=final_mixcolumns)
                assert cipher.encrypt_block(block) == c
                assert cipher.decrypt_block(c) == block


def test_aes_sbox_component_now_checks_table_hex(tmp_path):
    conn = init_db(tmp_path / "components.sqlite3")
    kb.ingest_all(conn)
    report = components.check_cipher(conn, "aes")
    assert report["ok"] is True
    sbox = next(r for r in report["results"] if r["name"] == "AES S-box")
    assert sbox["status"] == "ok"
    props = sbox["tables"][0]
    assert props["differential_uniformity"] == 4
    assert props["max_linear_bias"] == 0.125
    assert props["nonlinearity"] == 112.0
    conn.close()


def test_aes_three_full_round_integral_distinguisher():
    result = aes_integral.distinguish(3, trials=2, seed=11)
    assert result["status"] == "balanced"
    assert result["verified"] is True
    assert result["balanced_bytes_count"] == 16
    assert result["balanced_bytes"] == list(range(16))
    assert result["full_rounds"] is True
    assert result["data_log2"] == 8.0
    assert "not a full-round distinguisher" in result["model_boundary"]
    for variant, key_hex, total in (
        ("AES-192", "000102030405060708090a0b0c0d0e0f1011121314151617", 12),
        ("AES-256", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", 14),
    ):
        other = aes_integral.distinguish(
            3, trials=1, seed=3, key_hex=key_hex, variant=variant,
        )
        assert other["status"] == "balanced"
        assert other["verified"] is True
        assert other["variant"] == variant
        assert other["key_bits"] == len(bytes.fromhex(key_hex)) * 8
        assert other["total_rounds"] == total
        assert other["balanced_bytes_count"] == 16


def test_aes_square_attack_recovers_master_key_with_fixed_key():
    result = aes_integral.square_attack(4, sets=3, key=FIPS_KEY, seed=1)
    assert result["status"] == "recovered"
    assert result["verified"] is True
    assert result["key_matched"] is True
    assert result["recovered_key_hex"] == FIPS_KEY.hex()
    assert result["last_round_key_hex"] == aes.expand_key_128(FIPS_KEY, 4)[-1].hex()
    assert result["rounds"] == 4 and result["total_rounds"] == 10
    assert result["distinguisher_rounds"] == 3
    assert result["data"] == 768
    assert result["ambiguous_positions"] == []
    assert result["verification"]["ok"] is True
    assert "NOT break" in result["model_boundary"] or "does NOT break" in result["model_boundary"]
    check = aes_integral.verify_attack(result)
    assert check["ok"] is True
    assert check["checks"]["reencryption_matches"] is True
    assert check["checks"]["key_schedule_consistent"] is True


def test_aes_square_attack_random_key_and_tamper_detection():
    result = aes_integral.square_attack(4, sets=3, seed=42)
    assert result["status"] == "recovered" and result["verified"] is True
    assert result["key_matched"] is True
    expected = bytes.fromhex(result["recovered_key_hex"])
    # Independent replay of the reported check vector.
    ct = aes.encrypt_block(bytes.fromhex(result["check_plaintext_hex"]), expected, 4)
    assert ct.hex() == result["check_ciphertext_hex"]
    tampered = dict(result)
    tampered["check_ciphertext_hex"] = "00" * 16
    assert aes_integral.verify_attack(tampered)["ok"] is False
    tampered2 = dict(result)
    tampered2["last_round_key_hex"] = "00" * 16
    assert aes_integral.verify_attack(tampered2)["ok"] is False


def test_aes_square_attack_boundaries_and_plan():
    with pytest.raises(ValueError):
        aes_integral.square_attack(3)
    with pytest.raises(ValueError):
        aes_integral.square_attack(5)
    assert aes_integral.plan(4)["status"] == "implemented"
    assert any("Polytopic Sieving" in item["name"] for item in aes_integral.plan(4)["literature_best_known"])
    assert aes_integral.plan(4, variant="AES-192")["status"] == "not_implemented"
    assert aes_integral.plan(3)["status"] == "not_implemented"
    plan5 = aes_integral.plan(5)
    assert plan5["status"] == "not_implemented"
    assert "not broken" in plan5["model_boundary"]
    assert plan5["known_full_round_reference"]["time_log2"] == 126.18
    names = " ".join(item["name"] for item in plan5["literature_best_known"])
    assert "Polytopic Sieving" in names
    assert "Mixture differential" in names
    assert any("integral distinguisher" in item.get("boundary", "")
               for item in plan5["literature_best_known"])
    plan7 = aes_integral.plan(7)
    assert any("cross-ratio" in item["name"].lower() for item in plan7["literature_best_known"])
    assert any(item.get("variant") == "AES-192" for item in plan7["literature_best_known"])
    plan10 = aes_integral.plan(10)
    assert plan10["known_full_round_reference"]["time_log2"] == 126.18
    assert plan10["literature_best_known"][0]["time_log2"] == 126.18


def test_aes_registry_integration():
    attack = run_search("aes", "integral", 4, sets=3, seed=42)
    assert attack["status"] == "recovered"
    assert attack["verified"] is True
    assert attack["method"] == "integral"
    assert attack["kind"] == "integral-key-recovery"
    keyrec = run_search("aes", "key-recovery", 4, sets=3, seed=42)
    assert keyrec["status"] == "recovered" and keyrec["method"] == "key-recovery"
    dist = run_search("aes", "integral", 3, trials=2, seed=3)
    assert dist["status"] == "balanced" and dist["verified"] is True
    caps = capabilities.find("aes", "integral", "square-integral")
    assert caps and caps[0]["status"] == "implemented"
    assert caps[0]["scope"] == "reduced-round"
    assert capabilities.find("aes", "key-recovery", "square-integral")


def test_aes_attack_experiment_pipeline_and_replay(tmp_path):
    conn = init_db(tmp_path / "aes_pipeline.sqlite3")
    kb.ingest_all(conn)
    exp = pipeline.run_experiment(
        conn, "aes", "integral", max_rounds=4, config_extra={"sets": 3, "seed": 42},
    )
    assert exp["status"] == "completed"
    best = exp["best_result"]
    assert best["verified"] is True and best["status"] == "recovered"
    assert exp["benchmark_comparison"]["verdict"] == "within_benchmark"
    assert exp["benchmark_comparison"]["best_known_rounds"] >= 4
    runs = query(conn, "SELECT * FROM runs WHERE experiment_id=?", (exp["id"],))
    assert len(runs) == 1 and runs[0]["round_index"] == 4
    metrics = {r["metric"]: r["value"] for r in query(
        conn, "SELECT metric,value FROM results WHERE experiment_id=?", (exp["id"],),
    )}
    assert metrics["recovered_key_bytes"] == 16.0
    assert metrics["data_log2"] == pytest.approx(9.585)
    evidence_rows = query(conn, "SELECT * FROM evidence WHERE experiment_id=?", (exp["id"],))
    assert evidence_rows and evidence_rows[0]["kind"] == "experiment_bundle"
    replay = pipeline.replay_experiment(conn, str(exp["id"]))
    assert replay["status"] == "completed"
    assert replay["best_result"]["recovered_key_hex"] == best["recovered_key_hex"]
    check = pipeline.reproduction_check(conn, str(exp["id"]))
    assert check["ok"] is True and check["mismatches"] == []
    fixed = pipeline.run_aes_attack_experiment(
        conn, rounds=4, sets=3, seed=1, key_hex=FIPS_KEY.hex(),
    )
    fixed_replay = pipeline.replay_experiment(conn, str(fixed["id"]))
    assert fixed_replay["best_result"]["recovered_key_hex"] == FIPS_KEY.hex()
    conn.close()


def test_aes_integral_claim_contract_allows_only_reduced_round_claims(tmp_path):
    conn = init_db(tmp_path / "aes_contract.sqlite3")
    kb.ingest_all(conn)
    exp = pipeline.run_experiment(
        conn, "aes", "integral", max_rounds=4, config_extra={"sets": 3, "seed": 42},
    )
    result = contracts.check_experiment(conn, str(exp["id"]))
    assert result["contract"]["claim_type"] == "integral-key-recovery"
    assert result["ok"] is True
    assert result["unsupported_phrases"] == []
    assert any("reduced-round" in claim and "不能写成完整 10 轮 AES 破解" in claim
               for claim in result["allowed_claims"])
    repro = pipeline.reproduction_check(conn, str(exp["id"]))
    assert repro["ok"] is True
    after = contracts.check_experiment(conn, str(exp["id"]))
    assert after["verdict"] == "pass"
    # Overclaiming a full AES break in the report text must fail the contract.
    report = Path(exp["report_path"])
    report.write_text(report.read_text(encoding="utf-8") + "\n本实验完成了完整 10 轮 AES 破解。\n", encoding="utf-8")
    bad = contracts.check_experiment(conn, str(exp["id"]))
    assert bad["ok"] is False
    assert bad["unsupported_phrases"]
    conn.close()


def test_aes_attack_tool_skill_and_kb_records(tmp_path):
    conn = init_db(tmp_path / "aes_tools.sqlite3")
    kb.ingest_all(conn)
    ctx = ToolContext(conn=conn, workspace=tmp_path / "ws", role="researcher")
    plan = execute_tool("aes_attack", {"mode": "plan", "rounds": 5}, ctx)
    assert plan["ok"] and plan["result"]["status"] == "not_implemented"
    attack = execute_tool("aes_attack", {"mode": "attack", "rounds": 4, "sets": 3, "seed": 5}, ctx)
    assert attack["ok"] and attack["result"]["verified"] is True
    dist = execute_tool("aes_attack", {"mode": "distinguish", "rounds": 3, "trials": 1}, ctx)
    assert dist["ok"] and dist["result"]["status"] == "balanced"
    dist256 = execute_tool(
        "aes_attack", {"mode": "distinguish", "variant": "AES-256", "rounds": 3, "trials": 1}, ctx,
    )
    assert dist256["ok"] and dist256["result"]["variant"] == "AES-256"
    blocked = execute_tool(
        "aes_attack", {"mode": "attack", "variant": "AES-192", "rounds": 4, "sets": 3}, ctx,
    )
    assert blocked["ok"] is False
    plan5 = execute_tool("aes_attack", {"mode": "plan", "rounds": 5}, ctx)
    assert plan5["ok"] and plan5["result"]["literature_best_known"]
    recorded = execute_tool(
        "aes_attack", {"mode": "attack", "rounds": 4, "sets": 3, "seed": 6, "record": True}, ctx,
    )
    assert recorded["ok"] and recorded["result"]["status"] == "completed"
    assert recorded["result"]["best_result"]["verified"] is True
    via_exp = execute_tool(
        "run_experiment", {"cipher": "aes", "method": "integral", "max_rounds": 4, "sets": 2, "seed": 9}, ctx,
    )
    assert via_exp["ok"] and via_exp["result"]["best_result"]["verified"] is True
    # AES skill is available and discoverable.
    assert any(s["name"] == "aes-cryptanalysis" for s in skills.find_skills("AES Square", role="researcher"))
    skill = skills.get_skill("aes-cryptanalysis", role="researcher")
    assert skill and "aes_attack" in skill["allowed_tools"]
    # KB has the Square benchmark rows plus all three FIPS vectors.
    rows = query(conn, "SELECT * FROM attacks WHERE cipher_slug='aes' AND attack_type='integral'")
    assert any(r["rounds_broken"] == 4 and r["verified"] == 1 for r in rows)
    assert any(r["distinguisher_rounds"] == 3 and r["rounds_broken"] is None for r in rows)
    vectors = query(conn, "SELECT * FROM test_vectors WHERE cipher_slug='aes' AND verified=1")
    assert {v["variant"] for v in vectors} >= {"AES-128", "AES-192", "AES-256"}
    conn.close()
