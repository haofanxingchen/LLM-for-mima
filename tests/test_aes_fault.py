from pathlib import Path

import pytest

from symagent import capabilities, contracts, kb
from symagent.agent.tools import ToolContext, execute_tool
from symagent.analysis import aes_fault, aes_integral
from symagent.ciphers import aes
from symagent.db import init_db, query
from symagent.research import pipeline


FIPS_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
FIPS_PT = bytes.fromhex("00112233445566778899aabbccddeeff")


def test_fault_attack_recovers_full_10_round_aes128_key():
    result = aes_fault.fault_attack(
        rounds=10, faults_per_byte=5, key=FIPS_KEY, plaintext=FIPS_PT, seed=1,
    )
    assert result["status"] == "recovered"
    assert result["verified"] is True
    assert result["key_matched"] is True
    assert result["rounds"] == 10 and result["total_rounds"] == 10
    assert result["faults_total"] == 80
    assert result["recovered_key_hex"] == FIPS_KEY.hex()
    assert result["last_round_key_hex"] == aes.expand_key(FIPS_KEY, 10)[-1].hex()
    assert "NOT a black-box break" in result["model_boundary"]
    assert result["verification"]["ok"] is True
    assert result["per_byte_candidate_counts"] == [1] * 16
    check = aes_fault.verify_fault_attack(result)
    assert check["ok"] is True
    assert check["checks"]["reencryption_matches"] is True
    assert check["checks"]["fault_replay_matches"] is True


def test_fault_attack_random_key_and_tamper_detection():
    result = aes_fault.fault_attack(rounds=10, faults_per_byte=5, seed=7)
    assert result["verified"] is True and result["key_matched"] is True
    key = bytes.fromhex(result["recovered_key_hex"])
    # Independent replay of the stored normal ciphertext.
    pt = bytes.fromhex(result["check_plaintext_hex"])
    ct = bytes.fromhex(result["check_ciphertext_hex"])
    assert aes.encrypt_block(pt, key, 10) == ct
    # Fault propagation invariant: same plaintext, one faulted byte -> only one output byte differs.
    _, faulty = aes_fault.encrypt_pair_with_fault(
        pt, key, result["check_fault"]["byte"], result["check_fault"]["bit"], rounds=10,
    )
    assert faulty.hex() == result["check_fault"]["faulty_ciphertext_hex"]
    diff = [i for i in range(16) if faulty[i] != ct[i]]
    assert len(diff) == 1
    tampered = dict(result)
    tampered["check_fault"] = dict(result["check_fault"])
    tampered["check_fault"]["faulty_ciphertext_hex"] = "00" * 16
    assert aes_fault.verify_fault_attack(tampered)["ok"] is False
    tampered2 = dict(result)
    tampered2["last_round_key_hex"] = "00" * 16
    assert aes_fault.verify_fault_attack(tampered2)["ok"] is False


def test_fault_attack_ambiguous_with_too_few_faults_is_not_claimed_recovered():
    # With only one single-bit fault per byte most byte positions have wrong candidates.
    result = aes_fault.fault_attack(rounds=10, faults_per_byte=1, key=FIPS_KEY, seed=2)
    assert result["status"] in ("ambiguous", "failed")
    assert result["verified"] is False
    assert result["recovered_key_hex"] if "recovered_key_hex" in result else True


def test_fault_experiment_pipeline_replay_and_contract(tmp_path):
    conn = init_db(tmp_path / "aes_fault.sqlite3")
    kb.ingest_all(conn)
    assert capabilities.find("aes", "fault-analysis", "single-bit-dfa")
    exp = pipeline.run_experiment(
        conn, "aes", "fault-analysis", max_rounds=10,
        config_extra={"faults_per_byte": 5, "seed": 42},
    )
    assert exp["status"] == "completed"
    best = exp["best_result"]
    assert best["verified"] is True and best["status"] == "recovered"
    assert best["rounds"] == 10 and best["total_rounds"] == 10
    assert exp["benchmark_comparison"]["verdict"] == "no_verified_benchmark"
    runs = query(conn, "SELECT * FROM runs WHERE experiment_id=?", (exp["id"],))
    assert len(runs) == 1 and runs[0]["round_index"] == 10
    metrics = {r["metric"]: r["value"] for r in query(
        conn, "SELECT metric,value FROM results WHERE experiment_id=?", (exp["id"],),
    )}
    assert metrics["faults_total"] == 80.0
    assert metrics["recovered_key_bytes"] == 16.0
    evidence_rows = query(conn, "SELECT * FROM evidence WHERE experiment_id=?", (exp["id"],))
    assert evidence_rows and evidence_rows[0]["kind"] == "experiment_bundle"
    replay = pipeline.replay_experiment(conn, str(exp["id"]))
    assert replay["status"] == "completed"
    assert replay["best_result"]["recovered_key_hex"] == best["recovered_key_hex"]
    repro = pipeline.reproduction_check(conn, str(exp["id"]))
    assert repro["ok"] is True and repro["mismatches"] == []
    check = contracts.check_experiment(conn, str(exp["id"]))
    assert check["contract"]["claim_type"] == "fault-key-recovery"
    assert check["ok"] is True
    assert check["unsupported_phrases"] == []
    assert any("fault-model" in claim and "不是黑盒 AES 破解" in claim
               for claim in check["allowed_claims"])
    # Black-box overclaim must fail the fault-model contract.
    report = Path(exp["report_path"])
    report.write_text(report.read_text(encoding="utf-8") + "\n本实验完成了标准黑盒 AES-128 的破解。\n", encoding="utf-8")
    bad = contracts.check_experiment(conn, str(exp["id"]))
    assert bad["ok"] is False
    assert bad["unsupported_phrases"]
    conn.close()


def test_fault_agent_tool_and_high_round_plan():
    ctx = ToolContext(conn=None, workspace=Path("."))  # direct (non-recorded) tool path needs no DB
    result = execute_tool(
        "aes_attack", {"mode": "fault", "rounds": 10, "faults_per_byte": 5, "seed": 3}, ctx,
    )
    assert result["ok"] is True
    assert result["result"]["verified"] is True
    assert result["result"]["rounds"] == 10
    blocked = execute_tool(
        "aes_attack", {"mode": "fault", "variant": "AES-256", "rounds": 10}, ctx,
    )
    assert blocked["ok"] is False
    plan9 = aes_integral.plan(9)
    assert any(item.get("variant") == "AES-192" and "key-dependent sieve" in item["name"]
               for item in plan9["literature_best_known"])
    plan10 = aes_integral.plan(10)
    assert any(item.get("variant") == "AES-256" and item.get("data_log2") == 105.0
               for item in plan10["literature_best_known"])
