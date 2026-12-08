from symagent.analysis.arx import add_diff_prob, beam_search_speck, verify_speck_trail


def test_addition_probability_matches_bruteforce():
    n = 4
    mask = (1 << n) - 1
    for alpha, beta, gamma in [(0, 0, 0), (1, 0, 1), (1, 1, 0), (3, 5, 6), (0xF, 1, 0xE)]:
        count = 0
        for x in range(1 << n):
            for y in range(1 << n):
                if (((x + y) & mask) ^ (((x ^ alpha) + (y ^ beta)) & mask)) == gamma:
                    count += 1
        expected = count / float(1 << (2 * n))
        got = add_diff_prob(alpha, beta, gamma, n)
        assert abs(got - expected) < 1e-12


def test_speck_beam_search_and_verify():
    result = beam_search_speck("SPECK32/64", 4, beam_width=8, candidates=50, seed=3)
    assert result.rounds == 4
    assert len(result.trail) == 4
    assert result.probability_log2 <= 0
    verification = verify_speck_trail(result.trail, result.word_bits)
    assert verification["ok"] is True
    assert abs(verification["probability_log2"] - result.probability_log2) < 1e-6
