from symagent.analysis import empirical
from symagent.analysis.registry import run_search


def test_empirical_block_sampler():
    result = empirical.sample("tea", samples=20)
    assert result.status == "empirical"
    assert result.output_bits == 64
    assert result.top_differences


def test_empirical_stream_sampler_uses_nonce_mode():
    result = empirical.sample("chacha20", samples=10)
    assert result.output_bits == 512
    assert result.evidence["mode"] == "nonce-keystream"


def test_empirical_hash_sampler():
    result = empirical.sample("sha3", variant="SHA3-256", samples=10)
    assert result.output_bits == 256
    assert result.top_differences


def test_empirical_registry_and_alzette():
    result = empirical.sample("alzette", samples=10)
    assert result.output_bits == 64
    data = run_search("clefia", "sample", 0, samples=10)
    assert data["status"] == "empirical"
    assert data["method"] == "sample"
