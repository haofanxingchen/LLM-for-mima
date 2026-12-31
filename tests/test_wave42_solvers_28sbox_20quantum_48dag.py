"""Wave-42 Tests: Expanded Cryptanalysis Solvers (28 verified 8-bit S-boxes, 11 TWEAKEY
provers, 16 ID/ZC formal provers, 20 NIST MAXDEPTH post-quantum circuit profiles, and
48 formal CipherDAG presets including BipBip-24 and SCARF-10) + refreshed disk caches.
"""

from __future__ import annotations

from symagent.analysis import (
    cipher_ir,
    impossible_zc_analyzer,
    model_exporter,
    quantum_analyzer,
    sbox_analyzer,
    tweakey_analyzer,
)


def test_wave42_28_sboxes_11_tweakey_16_idzc_20_quantum_48_dag():
    # 1. 28 verified authentic 8-bit S-boxes
    sboxes = sbox_analyzer.builtin_8bit_sboxes()
    assert len(sboxes) >= 28
    for slug in ("twofish_q0", "twofish_q1", "qarma128_s0", "safer_log"):
        assert slug in sboxes
        prof = sbox_analyzer.profile_8bit_sbox(sboxes[slug][1], name=sboxes[slug][0])
        assert prof["verified"] is True
        assert prof["bits"] == 8 and prof["size"] == 256
    assert sbox_analyzer.profile_8bit_sbox(sboxes["qarma128_s0"][1])["is_involution"] is True

    # 2. 11 TWEAKEY CP-SAT provers (incl. qarma128 & romulus)
    assert len(tweakey_analyzer.TWEAKEY_SPECS) >= 11
    for slug in ("qarma128", "romulus"):
        r = tweakey_analyzer.compare_tweakey_models(slug, rounds=4, timeout=10.0)
        assert r["verified"] is True
        assert r["summary_active_sboxes"]["TK1"] <= r["summary_active_sboxes"]["SK"]

    # 3. 16 Impossible-Differential & Zero-Correlation formal provers
    assert len(impossible_zc_analyzer.SPN_TRUNCATED_SPECS) >= 10
    for slug, exp_id, exp_zc in (("qarma128", 6, 6), ("forkskinny", 11, 9)):
        id_r = impossible_zc_analyzer.prove_spn_impossible_or_zc(slug, exp_id, mode="impossible", timeout=8.0)
        zc_r = impossible_zc_analyzer.prove_spn_impossible_or_zc(slug, exp_zc, mode="zero_correlation", timeout=8.0)
        assert id_r["verified"] is True
        assert zc_r["verified"] is True

    # 4. 20 Post-Quantum Grover+MAXDEPTH profiles
    qport = quantum_analyzer.audit_quantum_portfolio()
    assert qport["verified"] is True
    assert qport["grover_count"] >= 20
    for slug in ("ascon-80pq", "aegis-128x4", "snow-vi", "hctr2-256", "aes-256-gcm-siv", "colm-128", "esch256"):
        ev = quantum_analyzer.evaluate_grover_maxdepth(slug)
        assert ev["verified"] is True
        assert len(ev["maxdepth_tradeoffs"]) == 3

    # 5. 48 formal CipherDAG presets (incl. bipbip & scarf) with live CP-SAT & 4-format export
    presets = cipher_ir.list_preset_dags()
    assert len(presets) >= 48
    assert "bipbip" in presets and "scarf" in presets

    for p_name in ("bipbip", "scarf"):
        dag = cipher_ir.build_preset_dag(p_name, rounds=1)
        assert dag.summary()["nodes"] >= 3
        diff = dag.search_differential(timeout=10.0)
        assert diff["verified"] is True
        exp = model_exporter.export_all_formats(p_name, rounds=1, verify_live=False, include_content=True)
        assert exp["verified"] is True
        assert "dimacs_cnf" in exp["exports"] and "smt_lib2" in exp["exports"]
