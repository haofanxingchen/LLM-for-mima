from pathlib import Path

from symagent import capabilities, contracts, kb
from symagent.agent.tools import ToolContext, execute_tool
from symagent.analysis import aes_blackbox_campaign as campaign
from symagent.analysis import aes_local_inversion as li
from symagent.db import init_db, query
from symagent.research import pipeline


FAST = dict(
    active_timeout=1.0, active_workers=2, integral_trials=1,
    local_inversion_bits=(8, 12), local_inversion_trials=12,
)


def test_campaign_reports_honest_negative_blackbox_result():
    result = campaign.run_campaign(10, seed=42, **FAST)
    assert result["status"] == "no_practical_blackbox_break"
    assert result["verified"] is True
    assert result["practical_blackbox_break"] is False
    assert result["blackbox_key_recovered"] is False
    assert result["recovered_key_hex"] is None
    assert result["rounds"] == 10 and result["total_rounds"] == 10
    assert "no practical" in result["model_boundary"].lower()
    assert "not a break" in result["model_boundary"].lower()
    assert len(result["methods_considered"]) >= 7
    assert len(result["combination_attempts"]) >= 7
    assert all(item["practical_full_10_aes128"] is False
               for item in result["combination_attempts"])
    assert all(item["blackbox_single_key"] is False
               for item in result["excluded_methods"])
    # Fault-model 10-round DFA must be listed as excluded, not as a black-box combo.
    assert any(item["id"] == "fault_dfa" for item in result["excluded_methods"])
    probes = result["local_probes"]
    assert probes["full_round_integral"]["status"] == "no_balance"
    assert probes["full_round_integral"]["balanced_bytes_count"] == 0
    active = probes["wide_trail"]
    assert active["verified"] is True and active["active_sboxes"] == 55
    assert active["optimality_proved"] is False
    runs = probes["local_inversion"]["runs"]
    assert runs and all(
        r["periodic_trials"] + r["quasi_periodic_trials"] + r["timed_out_trials"] == r["trials"]
        for r in runs
    )
    # The full-key cost audit must reject the preprint's practical-break claim.
    cost = probes["local_inversion"]["cost_audit"]
    assert cost["practical_black_box_10_round_break"] is False
    assert cost["fast_powering_is_not_black_box_shortcut"] is True
    assert li.fast_power_leaf_calls(10) == 1024
    markdown = campaign.to_markdown(result)
    assert "负结果" in markdown and "no_practical_blackbox_break" in markdown


def test_campaign_tamper_detection_rejects_positive_break_claim():
    result = campaign.run_campaign(10, seed=1, **FAST)
    tampered = dict(result)
    tampered["practical_blackbox_break"] = True
    assert campaign.verify_campaign(tampered)["ok"] is False
    tampered2 = dict(result)
    tampered2["blackbox_key_recovered"] = True
    tampered2["recovered_key_hex"] = "00" * 16
    assert campaign.verify_campaign(tampered2)["ok"] is False


def test_campaign_pipeline_replay_and_contract(tmp_path):
    conn = init_db(tmp_path / "aes_blackbox.sqlite3")
    kb.ingest_all(conn)
    assert capabilities.find("aes", "blackbox-campaign", "campaign-audit")
    exp = pipeline.run_experiment(
        conn, "aes", "blackbox-campaign", max_rounds=10,
        config_extra={"seed": 42, **FAST},
    )
    assert exp["status"] == "completed"
    best = exp["best_result"]
    assert best["verified"] is True
    assert best["status"] == "no_practical_blackbox_break"
    assert best["practical_blackbox_break"] is False
    assert best["blackbox_key_recovered"] is False
    assert best["recovered_key_hex"] is None
    runs = query(conn, "SELECT * FROM runs WHERE experiment_id=?", (exp["id"],))
    assert len(runs) == 1 and runs[0]["round_index"] == 10
    metrics = {r["metric"]: r["value"] for r in query(
        conn, "SELECT metric,value FROM results WHERE experiment_id=?", (exp["id"],),
    )}
    assert metrics["practical_blackbox_break"] == 0.0
    assert metrics["combination_attempts"] >= 7.0
    assert metrics["active_sboxes_10_round"] == 55.0
    assert metrics["integral_balanced_bytes_10_round"] == 0.0
    evidence_rows = query(conn, "SELECT * FROM evidence WHERE experiment_id=?", (exp["id"],))
    assert evidence_rows and evidence_rows[0]["kind"] == "experiment_bundle"
    replay = pipeline.replay_experiment(conn, str(exp["id"]))
    assert replay["status"] == "completed"
    assert replay["best_result"]["status"] == best["status"]
    assert replay["best_result"]["practical_blackbox_break"] is False
    repro = pipeline.reproduction_check(conn, str(exp["id"]))
    assert repro["ok"] is True and repro["mismatches"] == []
    check = contracts.check_experiment(conn, str(exp["id"]))
    assert check["contract"]["claim_type"] == "blackbox-campaign"
    assert check["ok"] is True
    assert check["verdict"] == "pass"
    assert check["unsupported_phrases"] == []
    assert any("负结果" in claim and "未找到" in claim for claim in check["allowed_claims"])
    # Positive overclaim appended to the report must fail the contract.
    report = Path(exp["report_path"])
    report.write_text(
        report.read_text(encoding="utf-8") + "\n本实验完成了标准黑盒 AES 破解。\n",
        encoding="utf-8",
    )
    bad = contracts.check_experiment(conn, str(exp["id"]))
    assert bad["ok"] is False
    assert bad["unsupported_phrases"]
    conn.close()


def test_campaign_agent_tool_non_record_path():
    ctx = ToolContext(conn=None, workspace=Path("."))
    result = execute_tool(
        "aes_attack",
        {"mode": "campaign", "rounds": 10, "seed": 3,
         "active_timeout": 1.0, "trials": 1, "local_inversion_trials": 6},
        ctx,
    )
    assert result["ok"] is True
    assert result["result"]["status"] == "no_practical_blackbox_break"
    assert result["result"]["practical_blackbox_break"] is False
    blocked = execute_tool(
        "aes_attack", {"mode": "campaign", "variant": "AES-256", "rounds": 10}, ctx,
    )
    assert blocked["ok"] is False
