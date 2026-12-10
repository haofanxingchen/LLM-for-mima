import json

from symagent import contracts, evidence
from symagent.db import init_db
from symagent.research import pipeline


def _experiment(conn, tmp_path, method="differential", best=None, status="completed",
                benchmark=None, report_text=""):
    exp = pipeline.create_experiment(conn, "sm4", method, 4)
    best = best or {
        "rounds": 4, "probability_log2": -6.0, "active_sboxes": 1,
        "verified": True, "verification": {"ok": True},
    }
    report = tmp_path / f"{exp['slug']}.md"
    report.write_text(report_text or "已独立复核的 4 轮差分特征。", encoding="utf-8")
    conn.execute(
        "UPDATE experiments SET status=?, best_result_json=?, benchmark_json=?, report_path=? WHERE id=?",
        (status, json.dumps(best), json.dumps(benchmark or {"verdict": "within_benchmark", "best_known_rounds": 23}),
         str(report), exp["id"]),
    )
    conn.commit()
    evidence.record_evidence(conn, "experiment_bundle", {"ok": True}, experiment_id=exp["id"])
    return exp


def test_contract_passes_with_verification_evidence_and_negated_claims(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "contract.sqlite3")
    exp = _experiment(conn, tmp_path, report_text="这是复现/基线；不能声称首次，也不是完整密钥恢复。")
    evidence.record_evidence(conn, "reproduction_check", {"ok": True}, experiment_id=exp["id"])
    result = contracts.check_experiment(conn, str(exp["id"]))
    assert result["verdict"] == "pass"
    assert result["ok"] is True
    assert result["allowed_claims"]
    assert "复现/基线" in result["allowed_claims"][-1]
    conn.close()


def test_contract_fails_on_unnegated_forbidden_claim(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "contract2.sqlite3")
    exp = _experiment(conn, tmp_path, report_text="我们首次实现全轮密钥恢复攻击。")
    result = contracts.check_experiment(conn, str(exp["id"]))
    assert result["verdict"] == "fail"
    assert result["ok"] is False
    categories = {item["category"] for item in result["unsupported_phrases"]}
    assert "novelty" in categories
    assert "key_recovery" in categories
    assert any(check["id"] == "claim_text_scan" and not check["ok"] for check in result["checks"])
    conn.close()


def test_contract_fails_without_independent_verification(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "contract3.sqlite3")
    exp = _experiment(
        conn, tmp_path,
        best={"rounds": 4, "probability_log2": -6.0, "verified": False},
    )
    result = contracts.check_experiment(conn, str(exp["id"]))
    assert result["verdict"] == "fail"
    assert any(check["id"] == "independent_verification" and not check["ok"]
               for check in result["checks"])
    conn.close()


def test_hull_contract_accepts_estimator_result(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "contract4.sqlite3")
    best = {
        "ok": True, "rounds": 5, "trail_count": 1,
        "best_log2": -12.0, "log2_lower_bound": -12.0, "gap_log2": 0.0,
    }
    exp = _experiment(
        conn, tmp_path, method="differential-hull", best=best,
        benchmark={}, report_text="固定端点下界，不写成完整 hull 概率。",
    )
    result = contracts.check_experiment(conn, str(exp["id"]))
    assert result["ok"] is True
    assert result["verdict"] in ("pass", "warn")
    assert "hull 下界" in result["allowed_claims"][0]
    conn.close()


def test_contract_check_can_record_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(tmp_path / "contract5.sqlite3")
    exp = _experiment(conn, tmp_path)
    result = contracts.check_experiment(conn, str(exp["id"]), record=True)
    assert result.get("evidence_id")
    kinds = [row["kind"] for row in evidence.list_evidence(conn, experiment_id=exp["id"])]
    assert "claim_contract_check" in kinds
    conn.close()
