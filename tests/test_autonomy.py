from symagent import autonomy, explore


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
