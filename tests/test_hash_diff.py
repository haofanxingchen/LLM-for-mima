import hashlib

from symagent.analysis import hash_diff


def test_md5_compression_matches_hashlib():
    for message in (b"", b"abc", b"The quick brown fox jumps over the lazy dog"):
        assert hash_diff.md5_digest(message) == hashlib.md5(message).hexdigest()


def test_md5_single_step_modification():
    block = bytes(64)
    target = 0x12345678
    result = hash_diff.modify_md5_word(block, 0, target)
    assert result["ok"]
    assert result["actual_b"] == f"{target:08x}"


def test_sha1_and_sm3_compression_match_hashlib():
    for message in (b"", b"abc", b"The quick brown fox jumps over the lazy dog"):
        assert hash_diff.sha1_digest(message) == hashlib.sha1(message).hexdigest()
        assert hash_diff.sm3_digest(message) == hashlib.new("sm3", message).hexdigest()


def test_sha256_compression_matches_hashlib():
    for message in (b"", b"abc", b"The quick brown fox jumps over the lazy dog"):
        assert hash_diff.sha256_digest(message) == hashlib.sha256(message).hexdigest()


def test_sha256_single_step_modification():
    block = bytes(64)
    target = 0x12345678
    result = hash_diff.modify_sha256_word(block, 0, target)
    assert result["ok"]
    assert result["actual_e"] == f"{target:08x}"


def test_sha512_compression_matches_hashlib():
    for message in (b"", b"abc", b"The quick brown fox jumps over the lazy dog"):
        assert hash_diff.sha512_digest(message) == hashlib.sha512(message).hexdigest()


def test_sha512_single_step_modification():
    block = bytes(128)
    target = 0x12345678
    result = hash_diff.modify_sha512_word(block, 0, target)
    assert result["ok"]
    assert result["actual_e"] == f"{target:016x}"


def test_sm3_single_step_modification():
    block = bytes(64)
    target = 0x12345678
    result = hash_diff.modify_sm3_word(block, 0, target)
    assert result["ok"]
    assert result["actual_tt1"] == f"{target:08x}"


def test_sha1_single_step_modification():
    block = bytes(64)
    target = 0x12345678
    result = hash_diff.modify_sha1_word(block, 0, target)
    assert result["ok"]
    assert result["actual_a"] == f"{target:08x}"


def test_hash_differential_zero_diff_is_deterministic():
    result = hash_diff.sample_hash_differential(
        "md5", bytes(8), bytes(8), samples=4, target=bytes(16), seed=1
    )
    assert result.target_hits == 4
    assert result.probability == 1.0
    assert result.top_differences[0]["diff"] == "00" * 16
