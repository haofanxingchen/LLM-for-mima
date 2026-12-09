from symagent import explore


def test_explore_markdown_shows_pilot_and_warning():
    idea = explore.Idea(
        "hash-rebound", "Rebound", "hash", "rebound", ("SPN",), "rebound", "desc", ("rebound",)
    )
    target = explore.Target("present", "PRESENT", "SPN", ("present",))
    hypothesis = {
        "idea": idea,
        "target": target,
        "title": "Rebound -> PRESENT",
        "attack_type": "rebound",
        "kb_gap": True,
        "recent_hits": [],
        "recent_count": 0,
        "score": 9.0,
        "pilot": {"cipher": "present", "method": "differential", "engine": "cpsat", "max_rounds": 5, "proxy": True, "note": "proxy"},
        "pilot_result": {"experiment": "present-differential-x", "status": "completed", "best": {"rounds": 5, "probability_log2": -20}, "report_path": "x.md"},
        "novelty_risk": "low",
    }
    md = explore.to_markdown([hypothesis], since="2025-01-01", live=True)
    assert "proxy pilot" in md
    assert "pilot 结果" in md
    assert "不是自动宣称新颖" in md


def test_explore_pilot_assignment():
    idea = explore.Idea(
        "hash-rebound", "Rebound", "hash", "rebound", ("SPN",), "rebound", "desc", ("rebound",)
    )
    present = explore.Target("present", "PRESENT", "SPN", ("present",))
    assert explore._pilot(idea, present)["proxy"] is True


def test_direct_differential_pilot_for_sm4():
    idea = explore.Idea(
        "differential-characteristic", "Differential characteristic", "block",
        "differential characteristic", ("SPN",), "differential", "desc", ("differential",)
    )
    target = explore.Target("sm4", "SM4", "SPN", ("sm4",))
    pilot = explore._pilot(idea, target)
    assert pilot["cipher"] == "sm4"
    assert pilot["proxy"] is False
