import json

from symagent import campaign, plans
from symagent.db import init_db


def _fake_response(content):
    return {"choices": [{"message": {"content": json.dumps(content)}}],
            "usage": {"total_tokens": 100}}


def test_campaign_step_timeout_is_capped():
    spec = campaign._validate_step({
        "kind": "research",
        "spec": {"type": "research", "cipher": "sm4", "method": "differential",
                 "max_rounds": 8, "engine": "cpsat", "timeout": 9999},
    })
    assert spec["timeout"] == 120


def test_campaign_start_creates_validated_steps(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(campaign, "STORE", tmp_path / "campaigns.yaml")
    monkeypatch.setattr(campaign, "load_config", lambda: {
        "llm": {"provider": "fake", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 2048}
    })
    payload = {
        "brief": "test brief",
        "known": ["known fact"],
        "gap": "test gap",
        "steps": [
            {"title": "SM4 4-round", "why": "baseline",
             "kind": "research",
             "spec": {"type": "research", "cipher": "sm4", "method": "differential",
                      "max_rounds": 3, "engine": "cpsat", "timeout": 10},
             "success_criteria": "completed", "stop_condition": "timeout"},
            {"title": "bad step", "why": "bad", "kind": "research",
             "spec": {"type": "research", "cipher": "aes", "max_rounds": 3}},
        ],
    }

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            return _fake_response(payload)

    monkeypatch.setattr(campaign, "LLMClient", FakeClient)
    result = campaign.start(conn, "Test campaign", "test goal", steps=3)
    assert result["ok"] is True
    assert len(result["plans"]) == 1
    assert result["rejected"]
    c = result["campaign"]
    assert c["slug"].startswith("campaign-")
    row = plans.get_plan(conn, str(result["plans"][0]["id"]))
    assert row["source"] == "campaign"
    assert row["spec"]["cipher"] == "sm4"
    conn.close()


def test_campaign_run_step_executes_and_stops(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(campaign, "STORE", tmp_path / "campaigns.yaml")
    monkeypatch.setattr(campaign, "load_config", lambda: {
        "llm": {"provider": "fake", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 2048}
    })

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            return _fake_response({
                "brief": "brief", "known": [], "gap": "gap",
                "steps": [{"title": "step", "why": "test", "kind": "research",
                           "spec": {"type": "research", "cipher": "simon",
                                    "max_rounds": 2, "engine": "cpsat", "timeout": 5},
                           "success_criteria": "ok", "stop_condition": "timeout"}],
            })

    monkeypatch.setattr(campaign, "LLMClient", FakeClient)
    started = campaign.start(conn, "Run campaign 2", "goal")
    assert started["ok"] is True
    monkeypatch.setattr(campaign.plans, "run_plan", lambda *args, **kwargs: {
        "ok": True, "status": "done", "result": {"status": "completed"},
        "plan": {"status": "done"},
    })
    monkeypatch.setattr(campaign, "_reflect", lambda *args, **kwargs: {
        "assessment": "done", "novelty": "unknown",
        "decision": "stop", "next_step": None,
    })
    result = campaign.run_step(conn, started["campaign"]["slug"], autonomous=True)
    assert result["ok"] is True
    assert result["campaign"]["status"] == "done"
    assert result["campaign"]["history"]
    conn.close()


def test_campaign_branch_creates_best_of_n_plans(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(campaign, "STORE", tmp_path / "campaigns.yaml")
    monkeypatch.setattr(campaign, "load_config", lambda: {
        "llm": {"provider": "fake", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 2048}
    })

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            if "branches" in str(args):
                return _fake_response({"branches": [
                    {"title": "branch A", "why": "A", "kind": "research",
                     "spec": {"type": "research", "cipher": "simon", "max_rounds": 2,
                              "engine": "cpsat", "timeout": 5},
                     "success_criteria": "ok", "stop_condition": "timeout"},
                    {"title": "branch B", "why": "B", "kind": "research",
                     "spec": {"type": "research", "cipher": "sm4", "max_rounds": 2,
                              "engine": "cpsat", "timeout": 5},
                     "success_criteria": "ok", "stop_condition": "timeout"},
                ]})
            return _fake_response({
                "brief": "brief", "known": [], "gap": "gap",
                "steps": [{"title": "step", "why": "test", "kind": "research",
                           "spec": {"type": "research", "cipher": "simon",
                                    "max_rounds": 2, "engine": "cpsat", "timeout": 5},
                           "success_criteria": "ok", "stop_condition": "timeout"}],
            })

    monkeypatch.setattr(campaign, "LLMClient", FakeClient)
    started = campaign.start(conn, "Branch campaign", "goal")
    result = campaign.suggest_branches(conn, started["campaign"]["slug"], n=2)
    assert result["ok"] is True
    assert len(result["branches"]) == 2
    groups = campaign.get_campaign(started["campaign"]["slug"])["branch_groups"]
    assert groups and len(groups[0]["plan_ids"]) == 2
    conn.close()


def test_campaign_tree_links_branch_parent(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(campaign, "STORE", tmp_path / "campaigns.yaml")
    monkeypatch.setattr(campaign, "load_config", lambda: {
        "llm": {"provider": "fake", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 2048}
    })

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            if "branches" in str(args):
                return _fake_response({"branches": [
                    {"title": "branch A", "why": "A", "kind": "research",
                     "spec": {"type": "research", "cipher": "simon", "max_rounds": 2,
                              "engine": "cpsat", "timeout": 5},
                     "success_criteria": "ok", "stop_condition": "timeout"},
                    {"title": "branch B", "why": "B", "kind": "research",
                     "spec": {"type": "research", "cipher": "sm4", "max_rounds": 2,
                              "engine": "cpsat", "timeout": 5},
                     "success_criteria": "ok", "stop_condition": "timeout"},
                ]})
            return _fake_response({
                "brief": "brief", "known": [], "gap": "gap",
                "steps": [{"title": "root step", "why": "test", "kind": "research",
                           "spec": {"type": "research", "cipher": "simon",
                                    "max_rounds": 2, "engine": "cpsat", "timeout": 5},
                           "success_criteria": "ok", "stop_condition": "timeout"}],
            })

    monkeypatch.setattr(campaign, "LLMClient", FakeClient)
    started = campaign.start(conn, "Tree campaign", "goal")
    root_id = int(started["plans"][0]["id"])
    branched = campaign.suggest_branches(
        conn, started["campaign"]["slug"], n=2, parent=root_id
    )
    assert branched["ok"] is True

    result = campaign.tree(conn, started["campaign"]["slug"])
    assert result["ok"] is True
    assert len(result["roots"]) == 1
    assert result["roots"][0]["plan_id"] == root_id
    assert len(result["roots"][0]["children"]) == 2
    assert result["summary"]["max_depth"] == 1
    text = campaign.tree_text(result)
    assert "#" + str(root_id) in text
    assert "branch A" in text
    conn.close()


def test_campaign_observer_is_read_only(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(campaign, "STORE", tmp_path / "campaigns.yaml")
    monkeypatch.setattr(campaign, "load_config", lambda: {
        "llm": {"provider": "fake", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 2048}
    })

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            return _fake_response({
                "brief": "brief", "known": [], "gap": "gap",
                "steps": [{"title": "step", "why": "test", "kind": "research",
                           "spec": {"type": "research", "cipher": "simon",
                                    "max_rounds": 2, "engine": "cpsat", "timeout": 5},
                           "success_criteria": "ok", "stop_condition": "timeout"}],
            })

    monkeypatch.setattr(campaign, "LLMClient", FakeClient)
    started = campaign.start(conn, "Observed campaign", "goal")
    before = [dict(p) for p in campaign._campaign_plans(conn, started["campaign"])]

    class ObserverClient(FakeClient):
        def chat(self, *args, **kwargs):
            return _fake_response({
                "state": "one step pending", "known": [], "gaps": ["no result"],
                "evidence_quality": "weak", "budget_risk": "low",
                "recommended_next": "run step", "should_stop": False,
                "needs_human": False,
            })

    monkeypatch.setattr(campaign, "LLMClient", ObserverClient)
    result = campaign.observe(conn, started["campaign"]["slug"])
    assert result["ok"] is True
    assert result["state"] == "one step pending"
    after = [dict(p) for p in campaign._campaign_plans(conn, started["campaign"])]
    assert [p["status"] for p in before] == [p["status"] for p in after]
    assert result["campaign"]["observations"]
    conn.close()


def test_campaign_run_step_requires_autonomous_approval(monkeypatch, tmp_path):
    conn = init_db(tmp_path / "test.sqlite3")
    monkeypatch.setattr(campaign, "STORE", tmp_path / "campaigns.yaml")
    monkeypatch.setattr(campaign, "load_config", lambda: {
        "llm": {"provider": "fake", "base_url": "http://example.invalid",
                "api_key": "x", "model": "fake", "max_tokens": 2048}
    })

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def chat(self, *args, **kwargs):
            return _fake_response({
                "brief": "brief", "known": [], "gap": "gap",
                "steps": [{"title": "step", "why": "test", "kind": "research",
                           "spec": {"type": "research", "cipher": "simon",
                                    "max_rounds": 2, "engine": "cpsat", "timeout": 5},
                           "success_criteria": "ok", "stop_condition": "timeout"}],
            })

    monkeypatch.setattr(campaign, "LLMClient", FakeClient)
    started = campaign.start(conn, "Run campaign", "goal")
    assert started["ok"] is True
    result = campaign.run_step(conn, started["campaign"]["slug"], autonomous=False)
    assert result["ok"] is False
    assert result["status"] == "needs_approval"
    conn.close()
