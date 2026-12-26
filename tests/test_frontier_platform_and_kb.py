"""Comprehensive tests for CLAASP-class CipherDAG, sboxU equivalence, AutoDiVer
realizability, Blind Discovery Benchmark, 4 frontier ciphers (BLAKE3, SipHash,
Deoxys-BC, Poseidon2), and KB gap-filling invariants.
"""

from symagent import db_audit, health, kb
from symagent.agent import tools
from symagent.analysis import arx_linear, blind_bench, cipher_ir, frontier_ciphers as fc, sbox_analyzer as sa
from symagent.ciphers import create_cipher, gift, present
from symagent.db import init_db
from symagent.web.app import create_app


def test_cipher_dag_claasp_linear_and_stats():
    # Exhaustive check of Wallen/Schulte-Geers MOD_ADD linear automaton on all 4096 4-bit triples
    for a in range(16):
        for b in range(16):
            for c in range(16):
                z = 0
                w = 0
                ok = True
                for i in range(3, -1, -1):
                    ai, bi, ci = (a >> i) & 1, (b >> i) & 1, (c >> i) & 1
                    if z == 0 and not (ai == bi == ci):
                        ok = False
                        break
                    w += z
                    z = z ^ ai ^ bi ^ ci
                pred = (2.0 ** (-w)) if ok else 0.0
                exact = abs(arx_linear.add_linear_corr(a, b, c, 4))
                assert abs(pred - exact) < 1e-9

    for preset in ("present", "speck32", "alzette", "lblock-feistel"):
        out = cipher_ir.analyze_preset_dag(preset, rounds=2, timeout=15.0)
        assert out["verified"] is True, f"DAG preset failed: {preset} -> {out}"
        assert out["differential"]["verified"] is True
        assert out["linear"]["verified"] is True
        assert out["statistical_tests"]["verified"] is True
        assert 0.0 <= out["statistical_tests"]["avalanche_mean"] <= 1.0


def test_sboxu_invariants_and_affine_equivalence():
    inv_p = sa.sbox_cryptographic_invariants(present.SBOX)
    assert inv_p["differential_branch_number"] == 3
    assert inv_p["linear_branch_number"] == 2
    assert inv_p["graph_algebraic_immunity"] == 2
    assert inv_p["is_optimal_4bit"] is True
    assert inv_p["boomerang_uniformity"] == 16

    # Affine-scrambled PRESENT S-box must be recovered with verified witness
    a_cols = [3, 6, 12, 8]
    b_cols = [5, 10, 3, 8]
    scrambled = [
        sa._apply_lin4(a_cols, present.SBOX[sa._apply_lin4(b_cols, x) ^ 7]) ^ 11
        for x in range(16)
    ]
    eq_pos = sa.check_affine_equivalence(present.SBOX, scrambled)
    assert eq_pos["affine_equivalent"] is True
    assert eq_pos["verified"] is True

    # PRESENT and GIFT S-boxes are provably affine/CCZ inequivalent
    eq_neg = sa.check_affine_equivalence(present.SBOX, gift.SBOX)
    assert eq_neg["affine_equivalent"] is False
    assert eq_neg["verified"] is True


def test_four_frontier_ciphers_and_analyzers():
    # Official BLAKE3 vectors
    b3 = create_cipher("blake3", "")
    assert b3.digest_hex("") == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert b3.digest_hex("616263") == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    assert fc.analyze_blake3_diff(2)["verified"] is True

    # Official SipHash-2-4 vectors
    sh = create_cipher("siphash", "000102030405060708090a0b0c0d0e0f", "SipHash-2-4")
    assert sh.digest_hex("") == "310e0edd47db6f72"
    assert sh.digest_hex("000102030405060708090a0b0c0d0e") == "e545be4961ca29a1"
    assert fc.analyze_siphash_diff(2)["verified"] is True

    # Deoxys-BC-256 reversible encryption + SK (25) vs RTK (5) CP-SAT active S-boxes
    dx = create_cipher("deoxys-bc", "000102030405060708090a0b0c0d0e0f", "Deoxys-BC-256", nonce_hex="00" * 16)
    ct = dx.encrypt_hex("00112233445566778899aabbccddeeff")
    assert dx.decrypt_hex(ct) == "00112233445566778899aabbccddeeff"
    sk4 = fc.analyze_deoxys_active(4, related_tweakey=False)
    rtk4 = fc.analyze_deoxys_active(4, related_tweakey=True, tweakey_words=2)
    assert sk4["verified"] is True and sk4["min_active_sboxes"] == 25
    assert rtk4["verified"] is True and rtk4["min_active_sboxes"] == 5

    # Poseidon2 Goldilocks bidirectional permutation + CICO algebraic interpolation
    p2 = create_cipher("poseidon2", "")
    pt = "0100000000000000020000000000000003000000000000000400000000000000"
    assert p2.decrypt_hex(p2.encrypt_hex(pt)) == pt
    cico = fc.analyze_poseidon2_cico(2, 1)
    assert cico["verified"] is True and cico["interpolated_degree"] == 27


def test_autodiver_blind_bench_tools_web_and_kb_invariants(tmp_path):
    real = blind_bench.verify_trail_realizability("speck32", rounds=2, keys=8, pairs_per_key=256, seed=42)
    assert real["verified"] is True and real["realizable"] is True

    bb = blind_bench.run_blind_discovery_benchmark(seed=2026, timeout=20.0)
    assert bb["verified"] is True
    assert bb["passed_challenges"] == 5
    assert bb["score_pct"] == 100.0

    # Full KB ingestion + zero duplicates + 34/34 executable method cards
    db_path = tmp_path / "frontier.sqlite3"
    conn = init_db(db_path)
    stats = kb.ingest_all(conn)
    assert stats["ciphers"] >= 47
    assert stats["standards"] >= 51
    assert stats["papers"] >= 406
    assert stats["code_templates"] >= 60
    assert stats["method_cards"] >= 34
    assert stats["skills"] >= 217

    mc_ref = conn.execute("SELECT COUNT(*) FROM method_cards WHERE status='reference-only'").fetchone()[0]
    assert mc_ref == 0

    audit = db_audit.audit(conn)
    assert audit["duplicates"]["papers"]["title_groups_count"] == 0
    assert audit["duplicates"]["papers"]["url_groups_count"] == 0

    ver = health.verify_vectors(conn)
    assert ver["ok"] is True and ver["passed"] >= 129

    # Agent tool dispatch for new primitives
    ctx = tools.ToolContext(conn=conn, workspace=tmp_path)
    for prim, cipher in [
        ("dag_linear_and_stats", "speck32"),
        ("sbox_invariants_and_equiv", "present"),
        ("trail_realizability", "speck32"),
        ("frontier_cipher_analysis", "deoxys-bc"),
    ]:
        out = tools.execute_tool("run_advanced_primitive", {"primitive": prim, "cipher": cipher}, ctx)
        assert out["ok"] is True, f"tool dispatch failed: {prim}/{cipher} -> {out}"
    conn.close()

    # Web API /api/blind-bench smoke check
    app = create_app(db_path)
    client = app.test_client()
    resp = client.get("/api/blind-bench?seed=2026")
    assert resp.status_code == 200
    assert resp.get_json()["passed_challenges"] == 5
