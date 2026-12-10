from symagent import ablation, contracts, evals, plans
from symagent.db import init_db, query


def test_ablation_modes_build_expected_context(tmp_path, monkeypatch):
    from symagent import evidence

    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    from symagent import kb

    kb.ingest_all(conn)
    ablation._seed(conn)

    baseline = ablation._build_mode(conn, "baseline", "task")
    assert baseline["message"] == "task"
    assert "get_research_context" not in {t["function"]["name"] for t in baseline["tools"]}

    dump = ablation._build_mode(conn, "dump", "task")
    assert "[平台原始数据 dump]" in dump["message"]
    assert dump["chars"] > baseline["chars"]

    pack = ablation._build_mode(conn, "pack", "task")
    assert "知识包" in pack["message"]
    assert "声明契约" in pack["message"]
    names = {t["function"]["name"] for t in pack["tools"]}
    assert "get_research_context" in names
    assert "check_claim_contract" not in names

    both = ablation._build_mode(conn, "pack_memory_contract", "task")
    names = {t["function"]["name"] for t in both["tools"]}
    assert "get_research_memory" in names
    assert "check_claim_contract" in names
    conn.close()


def test_ablation_grade_checks_facts_and_plan(tmp_path, monkeypatch):
    from symagent import evidence, kb

    monkeypatch.setattr(evidence, "DATA_DIR", tmp_path / "data")
    conn = init_db(":memory:")
    kb.ingest_all(conn)
    ablation._seed(conn)
    plans.create_plan(
        conn, "GIFT 5-round linear hull",
        {"type": "linear_hull", "cipher": "gift", "rounds": 5, "max_trails": 4},
        source="test", validate=True,
    )
    result = {
        "status": "completed",
        "summary": (
            "SM4 23 轮差分记录，出处 ePrint 2010/062；平台最佳 4 轮。"
            "已创建 GIFT-64 5 轮 linear hull proposed 计划。"
        ),
    }
    graded = ablation._grade(
        conn, result, ["create_plan", "finish"], "pack", 1.0, 100, 1000
    )
    assert graded["status"] == "pass", graded["checks"]
    conn.close()
