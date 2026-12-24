from __future__ import annotations

from symagent.analysis import bct_boomerang


def test_bct_known_sboxes_invariants_and_uniformity():
    bench = bct_boomerang.benchmark_known_sboxes(["present", "gift", "skinny4", "aes", "sm4"])
    assert bench["all_invariants_ok"] is True
    by_name = {row["name"]: row for row in bench["sboxes"]}
    # Cid et al. (EUROCRYPT 2018) known boomerang uniformities:
    assert by_name["aes"]["boomerang_uniformity"] == 6
    assert by_name["aes"]["differential_uniformity"] == 4
    assert by_name["sm4"]["boomerang_uniformity"] == 6
    assert by_name["present"]["boomerang_uniformity"] == 16
    assert by_name["present"]["prob1_switch_count"] > 0
    assert by_name["present"]["incompatible_zero_count"] > 0
    assert by_name["gift"]["boomerang_uniformity"] == 16
    assert by_name["skinny4"]["boomerang_uniformity"] == 16


def test_present_bct_paper_reproduction_end_to_end():
    result = bct_boomerang.reproduce_present_bct_paper(samples_1r=256, samples_3r=4096, seed=42)
    assert result["verified"] is True
    assert result["present_1r_prob1_switch"]["ok"] is True
    assert result["present_1r_prob1_switch"]["empirical"]["observed_prob"] == 1.0
    assert result["present_1r_incompatible_trap"]["ok"] is True
    assert result["present_1r_incompatible_trap"]["empirical"]["hits"] == 0
    assert result["present_3r_bct_sandwich"]["ok"] is True
    assert result["present_3r_bct_sandwich"]["empirical"]["hits"] >= 10
