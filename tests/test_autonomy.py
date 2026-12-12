import json

from symagent import autonomy, explore, plans
from symagent.db import init_db


def test_run_literature_cycle_handles_errors(monkeypatch):
    from symagent import literature_auto

    monkeypatch.setattr(
        literature_auto, "auto_cycle",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    report = autonomy.run_literature_cycle(None)
    assert report["error"] == "offline"


def test_run_literature_cycle_success(monkeypatch):
    from symagent import literature_auto

    monkeypatch.setattr(
        literature_auto, "auto_cycle",
        lambda *args, **kwargs: {"promotion": {"promoted": 2}},
    )
    assert autonomy.run_literature_cycle(None)["promotion"]["promoted"] == 2


def test_serialize_hypothesis():
    idea = explore.Idea("differential-clustering", "Clustering", "block", "differential", ("SPN",), "differential", "desc", ("clustering",))
    target = explore.Target("gift", "GIFT-64", "SPN", ("gift",))
    h = {
        "idea": idea,
        "target": target,
        "title": "Clustering -> GIFT",
        "attack_type": "differential",
        "score": 9.0,
        "kb_gap": True,
        "recent_count": 0,
        "novelty_risk": "low",
        "status": "new",
        "pilot": None,
        "pilot_result": None,
        "live_hits": [],
    }
    item = autonomy._serialize(h)
    assert item["key"] == "differential-clustering::gift"
    assert item["target"] == "gift"
    assert item["status"] == "new"


def test_run_pilot_without_spec_is_needs_model():
    idea = explore.Idea("x", "X", "hash", "x", ("SPN",), "x", "desc", ("x",))
    target = explore.Target("gift", "GIFT-64", "SPN", ("gift",))
    h = {"idea": idea, "target": target, "pilot": None}
    assert autonomy.run_pilot(None, h) == {"status": "needs_model"}


def test_merge_serialized_preserves_old_hypotheses():
    new = [{"key": "a::x", "status": "new"}]
    stored = {"a::x": {"key": "a::x", "status": "old"},
              "b::y": {"key": "b::y", "status": "proxy_only"}}
    merged = autonomy._merge_serialized(new, stored)
    assert {item["key"] for item in merged} == {"a::x", "b::y"}
    assert next(item for item in merged if item["key"] == "a::x")["status"] == "new"
    assert next(item for item in merged if item["key"] == "b::y")["status"] == "proxy_only"


def test_llm_planner_rejects_impossible_spec(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(autonomy, "PLAN_STORE", tmp_path / "llm-plans.yaml")
    monkeypatch.setattr(autonomy, "load_config", lambda: {
        "llm": {"provider": "test", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 1000}
    })

    response = {
        "recommended": {
            "title": "Impossible AES plan",
            "why": "test",
            "kind": "executable",
            "run_spec": {"type": "research", "cipher": "aes", "max_rounds": 4},
            "model_to_build": "AES is not implemented for this model",
        }
    }

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            return {"choices": [{"message": {"content": json.dumps(response)}}],
                    "usage": {"total_tokens": 10}}

    monkeypatch.setattr(autonomy, "LLMClient", FakeClient)
    idea = explore.Idea("differential-clustering", "Clustering", "block", "differential",
                        ("SPN",), "differential", "desc", ("clustering",))
    target = explore.Target("present", "PRESENT", "SPN", ("present",))
    h = {
        "idea": idea, "target": target, "title": "Clustering -> PRESENT",
        "status": "new", "score": 9.0, "kb_gap": True, "novelty_risk": "low",
        "pilot": None, "attack_type": "differential", "live_hits": [],
    }
    result = autonomy._llm_plan(conn, [h])
    assert result["recommended"]["kind"] == "needs_model"
    row = plans.get_plan(conn, str(result["plan_id"]))
    assert row is not None
    assert row["kind"] == "needs_model"
    conn.close()


def test_llm_planner_marks_valid_proxy_experiment(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(autonomy, "PLAN_STORE", tmp_path / "llm-plans.yaml")
    monkeypatch.setattr(autonomy, "load_config", lambda: {
        "llm": {"provider": "test", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 1000}
    })
    response = {
        "recommended": {
            "title": "GIFT linear hull proxy",
            "why": "test",
            "kind": "executable",
            "run_spec": {"type": "linear_hull", "cipher": "gift",
                         "rounds": 4, "max_trails": 3},
        }
    }

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            return {"choices": [{"message": {"content": json.dumps(response)}}],
                    "usage": {"total_tokens": 10}}

    monkeypatch.setattr(autonomy, "LLMClient", FakeClient)
    idea = explore.Idea("hash-mitm-preimage", "MITM", "hash", "mitm",
                        ("SPN",), "mitm", "desc", ("mitm",))
    target = explore.Target("gift", "GIFT-64", "SPN", ("gift",))
    h = {
        "idea": idea, "target": target, "title": "MITM -> GIFT",
        "status": "new", "score": 8.0, "kb_gap": True, "novelty_risk": "low",
        "pilot": None, "attack_type": "mitm", "live_hits": [],
    }
    result = autonomy._llm_plan(conn, [h])
    assert result["recommended"]["kind"] == "proxy"
    row = plans.get_plan(conn, str(result["plan_id"]))
    assert row["kind"] == "linear_hull"
    assert row["spec"]["proxy"] is True
    conn.close()
