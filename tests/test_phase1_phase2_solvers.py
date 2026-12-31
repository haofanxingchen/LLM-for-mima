"""Unit tests for Phase 1 & Phase 2 cryptanalysis engines:
- CipherDAG AND/SHIFT ops, 22 presets, formal Impossible-Diff & Zero-Correlation provers
- 4-format formal model export with AND/SHIFT (PySAT + Z3 live verified)
- Generic SPN Differential & Linear Hull clustering (spn_hull)
- Rebound Inbound/Outbound solver (rebound_analyzer)
- MitM & Biclique Autoguess analyzer (mitm_analyzer)
- Fresh-key empirical statistical verifier (empirical_verifier)
- Fast 8-bit S-box cryptographic audit suite (sbox_analyzer.audit_all_8bit_sboxes)
"""
from __future__ import annotations

from symagent.analysis import (
    cipher_ir,
    empirical_verifier,
    mitm_analyzer,
    model_exporter,
    rebound_analyzer,
    registry,
    sbox_analyzer,
    spn_ciphers,
    spn_hull,
)


def test_cipherdag_and_shift_presets_and_formal_provers():
    presets = cipher_ir.list_preset_dags()
    assert len(presets) >= 22
    for p in ("simon32", "simeck32", "tea", "xtea", "twine-feistel"):
        assert p in presets
        r = 3 if p in ("simon32", "simeck32") else 2
        res = cipher_ir.analyze_preset_dag(p, rounds=r, timeout=10.0)
        assert res["verified"] is True
        exp = model_exporter.export_all_formats(p, rounds=2, verify_live=True)
        assert exp["verified"] is True

    # Formal CP-SAT Impossible-Diff & Zero-Correlation proofs over CipherDAG
    s2 = cipher_ir.build_simon32_dag(rounds=2)
    assert s2.check_impossible_differential({"x0": 0, "y0": 1}, {"out_x": 0, "out_y": 0})["impossible"] is True
    assert s2.check_zero_correlation({"x0": 0, "y0": 1}, {"out_x": 0, "out_y": 0})["zero_correlation"] is True
    sp2 = cipher_ir.build_speck32_dag(rounds=2)
    assert sp2.check_impossible_differential({"x0": 0, "y0": 1}, {"out_x": 0, "out_y": 0})["impossible"] is True


def test_generic_spn_hull_matches_empirical_verifier():
    # Theoretical CP-SAT differential hull vs fresh-key empirical encryption on SKINNY-2r
    dh = spn_hull.estimate_diff_hull("skinny", 2, max_trails=8, timeout=30.0, workers=4)
    assert dh["ok"] and dh["verified"] and dh["trail_count"] >= 2
    ev = empirical_verifier.verify_differential_empirical(
        "skinny", 2, int(dh["input_diff"], 16), int(dh["output_diff"], 16),
        samples=4096, expected_prob_log2=dh["log2_lower_bound"], seed=42,
    )
    assert ev["verified"] is True
    assert abs(ev["empirical_prob_log2"] - dh["log2_lower_bound"]) < 0.35

    # Linear hull on MANTIS-2r via registry
    lh = registry.run_search("mantis", "linear-hull", 2, max_trails=6, timeout=30.0, workers=4)
    assert lh["ok"] and lh["verified"] and lh["trail_count"] >= 2

    # Empirical Boomerang quartet & DL verification
    tr1 = spn_ciphers.search("skinny", 1, timeout=5.0, workers=4)
    bm_ev = empirical_verifier.verify_boomerang_quartet_empirical(
        "skinny", 2, int(tr1.input_diff, 16), int(tr1.output_diff, 16), samples=512, seed=7
    )
    assert bm_ev["verified"] is True
    dl_ev = empirical_verifier.verify_dl_empirical("speck32", 2, 0x00400000, 0x00000001, samples=2048, seed=7)
    assert dl_ev["distinguisher_confirmed"] is True


def test_rebound_mitm_and_8bit_sbox_audit():
    for c in ("skinny", "mantis", "photon", "groestl"):
        reb = rebound_analyzer.analyze_rebound(c, inbound_rounds=2, outbound_forward=2, outbound_backward=2)
        assert reb["verified"] is True
        if c in spn_ciphers.ALL_SPN_SPECS:
            assert reb["concrete_inbound_pair"]["verified"] is True

    mitm = mitm_analyzer.analyze_mitm_dag("simon32", rounds=3, key_bits=128)
    assert mitm["verified"] is True
    assert mitm["mitm_estimate"]["verdict"] == "better_than_bruteforce"

    s8 = sbox_analyzer.audit_all_8bit_sboxes()
    assert s8["verified"] is True
    assert s8["count"] >= 15
    by_slug = {item["slug"]: item for item in s8["items"]}
    assert by_slug["aes"]["differential_uniformity"] == 4
    assert by_slug["aes"]["nonlinearity"] == 112
    assert by_slug["aes"]["algebraic_degree"] == 7
    assert by_slug["sm4"]["differential_uniformity"] == 4
    assert by_slug["kuznyechik"]["differential_uniformity"] == 8
    assert by_slug["clefia_s0"]["differential_branch_number"] == 3
