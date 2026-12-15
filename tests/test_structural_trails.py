from symagent.analysis import (
    arx_trails,
    belt_trail,
    boolean_trails,
    camellia_trail,
    clefia_trail,
    gimli_trail,
    sha3_trail,
    stream_qr,
    zuc_trail,
)
from symagent.analysis.registry import run_search


def test_tea_xtea_hight_structural_trails():
    tea = arx_trails.tea_search(cycles=1, timeout=60)
    assert tea.verified
    xtea = arx_trails.xtea_search(cycles=1, timeout=60)
    assert xtea.verified
    hight = arx_trails.hight_search(rounds=2, timeout=60)
    assert hight.verified


def test_clefia_camellia_byte_trails():
    clefia = clefia_trail.search(rounds=1, timeout=60)
    assert clefia.verified
    assert clefia.probability_log2 < 0
    camellia = camellia_trail.search(rounds=1, timeout=60)
    assert camellia.verified
    assert camellia.probability_log2 < 0


def test_gimli_boolean_trail():
    result = gimli_trail.search(rounds=2, timeout=60)
    assert result.verified
    assert result.probability_log2 < 0


def test_grain_and_trivium_boolean_trails():
    grain = boolean_trails.grain_search(rounds=16, timeout=60)
    assert grain.verified
    assert grain.probability_log2 < 0
    trivium = boolean_trails.trivium_search(rounds=70, timeout=60)
    assert trivium.verified
    assert trivium.probability_log2 < 0


def test_zuc_f_function_trail():
    result = zuc_trail.search(input_diff=1, timeout=60)
    assert result.verified
    assert result.probability_log2 < 0


def test_chacha_salsa_quarter_round_trails():
    for cipher in ("chacha20", "salsa20"):
        result = stream_qr.search(cipher)
        assert result.verified
        assert result.probability_log2 <= 0


def test_belt_g_permutation_and_short_trail():
    assert sorted(belt_trail._g_perm(5)) == list(range(32))
    result = belt_trail.search(rounds=1, timeout=120)
    assert result.status in ("optimal", "feasible")
    assert result.probability_log2 < 0


def test_sha3_spec_and_linear_layer():
    import random

    random.seed(11)
    assert len(sha3_trail.SPEC.groups_resolved) == 320
    assert sorted(sha3_trail.SBOX) == list(range(32))
    for _ in range(4):
        a = random.getrandbits(1600)
        b = random.getrandbits(1600)
        assert sha3_trail.linear(a ^ b) == (sha3_trail.linear(a) ^ sha3_trail.linear(b))


def test_generic_method_planner_fallback_is_labeled():
    data = run_search("sm4", "integral", 4, timeout=20)
    assert data["method"] == "integral"
    assert data["kind"] == "method-plan"
    assert data["status"] == "heuristic"
    assert data["verified"] is False
    assert data["verification"]["level"] == "planning-only"


def test_speck_linear_model():
    data = run_search("speck", "linear", 6, timeout=60)
    assert data["verified"] is True
    assert data["correlation_log2"] < 0
    assert data["model_boundary"]


def test_simon_lea_sparx_linear_models():
    simon = run_search("simon", "linear", 6, timeout=60)
    assert simon["verified"] is True
    assert simon["correlation_log2"] < 0
    assert simon["model_boundary"]
    lea = run_search("lea", "linear", 4, timeout=60)
    assert lea["verified"] is True
    assert lea["correlation_log2"] < 0
    assert lea["model_boundary"]
    sparx = run_search("sparx", "linear", 3, timeout=60)
    assert sparx["verified"] is True
    assert sparx["correlation_log2"] < 0
    assert sparx["model_boundary"]


def test_sm4_linear_model():
    data = run_search("sm4", "linear", 4, timeout=90)
    assert data["verified"] is True
    assert data["correlation_log2"] < 0
    assert data["active"] >= 1
    assert data["verification"]["active_sboxes"] >= 1
    assert data["model_boundary"]


def test_bit_expr_frontend_extracts_reference_circuits():
    from symagent.analysis import bit_expr

    for cipher, rounds, kwargs in (
        ("simon", 4, {"word_bits": 16}),
        ("speck", 4, {"word_bits": 16}),
        ("lea", 3, {}),
        ("sparx", 3, {"words": 4}),
    ):
        circuit = bit_expr.extract_circuit(cipher, rounds, **kwargs)
        stats = circuit.stats()
        assert stats["nodes"] > 0
        assert stats["inputs"] >= 2
        ref = circuit.reference_check(samples=2)
        assert ref["ok"] is True, cipher
        result = bit_expr.search_linear(cipher, rounds, timeout=60, **kwargs)
        assert result["verified"] is True, cipher
        assert result["correlation_log2"] < 0, cipher
        assert result["reference_equivalence"]["ok"] is True, cipher
        assert result["circuit"]["hash"]
    # Cross-check the bit-expression compiler against the dedicated SIMON model.
    dedicated = run_search("simon", "linear", 4, timeout=60)
    via_circuit = run_search("simon", "linear", 4, timeout=60, engine="bit-expr")
    assert via_circuit["correlation_log2"] == dedicated["correlation_log2"]


def test_bit_expr_extended_linear_models():
    from symagent.analysis import bit_expr

    for cipher, rounds, kwargs in (
        ("tea", 2, {}),
        ("xtea", 2, {}),
        ("chacha20", 1, {}),
        ("salsa20", 1, {}),
        ("cham", 2, {}),
        ("gimli", 3, {}),
    ):
        circuit = bit_expr.extract_circuit(cipher, rounds, **kwargs)
        assert circuit.stats()["nodes"] > 0
        ref = circuit.reference_check(samples=2)
        assert ref["ok"] is True, cipher
        result = bit_expr.search_linear(cipher, rounds, timeout=60, **kwargs)
        assert result["verified"] is True, cipher
        assert result["correlation_log2"] < 0, cipher
        assert result["reference_equivalence"]["ok"] is True, cipher
        data = run_search(cipher, "linear", rounds, timeout=60)
        assert data["verified"] is True, cipher
        assert data["model_boundary"], cipher


def test_arx_linear_models_for_alzette_and_cham():
    alzette = run_search("alzette", "linear", 4, timeout=60)
    assert alzette["verified"] is True
    assert alzette["correlation_log2"] < 0
    cham = run_search("cham", "linear", 12, timeout=60)
    assert cham["verified"] is True
    assert cham["correlation_log2"] < 0


def test_aes_linear_wide_trail_bound():
    data = run_search("aes", "linear", 4, timeout=30)
    assert data["method"] == "linear"
    assert data["verified"] is True
    assert data["active_sboxes"] == 25


def test_spn_linear_models_for_ascon_photon_xoodoo():
    for cipher in ("ascon", "photon", "xoodoo"):
        data = run_search(cipher, "linear", 1, timeout=60)
        assert data["method"] == "linear"
        assert data["verified"] is True
        assert data["probability_log2"] <= 0


def test_hash_message_modification_registry_dispatch():
    for cipher in ("md5", "sha1", "sha256", "sha512", "sm3"):
        data = run_search(cipher, "message-modification", 1)
        assert data["verified"] is True
        assert data["method"] == "message-modification"
        assert data["trail"]


def test_registry_dispatch_for_new_models():
    for cipher, rounds in (
        ("tea", 1), ("xtea", 1), ("hight", 2), ("clefia", 1),
        ("camellia", 1), ("gimli", 2), ("grain-128", 16),
        ("grain-128aead", 16), ("trivium", 70), ("chacha20", 1),
        ("salsa20", 1), ("zuc", 1),
    ):
        data = run_search(cipher, "differential", rounds, timeout=60)
        assert data["method"] == "differential"
        assert data["verified"], cipher
