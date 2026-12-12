from symagent.analysis import key_recovery, spn_ciphers
from symagent.analysis.registry import run_search


def test_plan_from_trail_counts_recovery_sboxes():
    spec = spn_ciphers.DIVISION_SPECS["present"]
    from symagent.analysis import spn
    result = spn.search(spec, 4, timeout=30, workers=4)
    plan = key_recovery.plan_from_trail(
        spec, result.trail, key_bits=80, recovery_rounds=1
    )
    assert plan.distinguisher_rounds == 4
    assert plan.total_rounds == 5
    assert plan.active_recovery_sboxes >= 1
    assert plan.guessed_key_bits == plan.active_recovery_sboxes * 4
    assert plan.data_log2 == round(1 - plan.probability_log2, 4)


def test_plan_from_search_and_registry():
    plan = key_recovery.plan_from_search(
        "present", 4, key_bits=80, recovery_rounds=1, timeout=30
    )
    assert plan.verdict in ("better_than_bruteforce", "data_bound", "no_gain")
    data = run_search(
        "present", "key-recovery", 4, recovery_rounds=1, key_bits=80, timeout=30
    )
    assert data["method"] == "key-recovery"
    assert data["guessed_key_bits"] == data["active_recovery_sboxes"] * 4
    assert data["total_rounds"] == 5
