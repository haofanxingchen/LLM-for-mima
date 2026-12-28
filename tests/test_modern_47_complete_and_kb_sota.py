"""Verification suite for 100% coverage of the 47 modern symmetric/hash families
from CipherLab_现代对称密码与哈希算法知识库推荐名单_无历史弃用版_20261225.pdf
and the 2026 local KB SOTA refresh.
"""
from __future__ import annotations

import hashlib

import pytest

from symagent.ciphers import create_cipher, supported
from symagent.db import connect
from symagent.kb import validate

NEW_13_SLUGS = (
    "snow-v",
    "rocca-s",
    "lol",
    "acorn",
    "ripemd160",
    "groestl",
    "jh",
    "skein",
    "whirlpool",
    "streebog",
    "lsh",
    "reinforced-concrete",
    "haraka",
)

# All 47 modern cipher/hash families recommended in the PDF (mapped to SymAgent slugs)
PDF_47_FAMILIES = (
    # 24 Block / Stream / AEAD families
    "aes", "sm4", "camellia", "aria", "serpent", "twofish", "kuznyechik", "clefia",
    "skinny", "present", "gift", "ascon", "deoxys-bc", "simon", "speck", "simeck",
    "prince", "qarma64", "chacha20", "zuc", "snow-v", "rocca-s", "lol", "acorn",
    # Also verifying grain-128aead & tinyjambu & xoodyak & sparkle
    "grain-128aead", "tinyjambu", "xoodyak", "sparkle",
    # 23 Hash families
    "sha256", "sha512", "sha3", "sm3", "blake2b", "blake2s", "blake3",
    "kangarootwelve", "turboshake", "ripemd160", "groestl", "jh", "skein",
    "whirlpool", "streebog", "lsh", "gimli", "photon", "xoodoo",
    "poseidon2", "rescue-prime", "griffin", "anemoi", "reinforced-concrete", "haraka",
)


def test_supported_contains_all_89_and_47_pdf_families():
    sup = set(supported())
    assert len(sup) >= 89
    for slug in NEW_13_SLUGS:
        assert slug in sup, f"missing newly added slug: {slug}"
    for slug in PDF_47_FAMILIES:
        assert slug in sup, f"missing PDF recommended family slug: {slug}"


def test_snow_v_official_tosc2019_kat():
    c = create_cipher("snow-v", "00" * 32, "SNOW-V", "00" * 16)
    expected = "69ca6daf9ae3b72db134a85a837e419dec08aad39d7b0f009b60b28c534300ed"
    assert c.encrypt_hex("00" * 32) == expected
    # Roundtrip
    pt = "0123456789abcdef" * 4
    c1 = create_cipher("snow-v", "00" * 32, "SNOW-V", "00" * 16)
    c2 = create_cipher("snow-v", "00" * 32, "SNOW-V", "00" * 16)
    ct = c1.encrypt_hex(pt)
    assert c2.decrypt_hex(ct) == pt


def test_rocca_s_official_draft_tv1_and_roundtrip():
    c = create_cipher("rocca-s", "00" * 32, "Rocca-S", "00" * 16)
    ct, tag = c.seal(bytes(64), aad=bytes(32))
    assert ct.hex() == (
        "9ac3326495a8d414fe407f47b54410502481cf79cab8c0a669323e07711e4617"
        "0de5b2fbba0fae8de7c1fccaeefc362624fcfdc15f8bb3e64457e8b7e37557bb"
    )
    assert tag.hex() == "8df934d1483710c9410f6a089c4ced9791901b7e2e661206202db2cc7a24a386"
    assert c.open(ct, tag, aad=bytes(32)) == bytes(64)
    # Tamper detection
    bad_tag = bytes([tag[0] ^ 1]) + tag[1:]
    with pytest.raises(ValueError):
        c.open(ct, bad_tag, aad=bytes(32))


def test_acorn128v3_roundtrip_and_auth():
    c = create_cipher("acorn", "00" * 16, "ACORN-128v3", "00" * 16)
    ct, tag = c.seal(b"SymAgent ACORN-128v3 test", aad=b"header")
    assert len(tag) == 16
    assert c.open(ct, tag, aad=b"header") == b"SymAgent ACORN-128v3 test"
    with pytest.raises(ValueError):
        c.open(ct, tag, aad=b"wrong-header")


def test_lol_mini_and_double_roundtrip():
    for variant in ("LOL-MINI", "LOL-DOUBLE"):
        c1 = create_cipher("lol", "00" * 32, variant, "00" * 16)
        c2 = create_cipher("lol", "00" * 32, variant, "00" * 16)
        pt = "deadbeefcafebabe" * 4
        ct = c1.encrypt_hex(pt)
        assert ct != pt
        assert c2.decrypt_hex(ct) == pt


def test_ripemd160_official_kats_and_hashlib():
    h = create_cipher("ripemd160", "", "RIPEMD-160")
    assert h.digest(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert h.digest(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    sample = b"The quick brown fox jumps over the lazy dog" * 3
    assert h.digest(sample).hex() == hashlib.new("ripemd160", sample).hexdigest()


def test_groestl_official_sha3_kats():
    h256 = create_cipher("groestl", "", "Groestl-256")
    assert h256.digest(b"").hex() == "1a52d11d550039be16107f9c58db9ebcc417f16f736adb2502567119f0083467"
    assert h256.digest(b"The quick brown fox jumps over the lazy dog").hex() == (
        "8c7ad62eb26a21297bc39c2d7293b4bd4d3399fa8afab29e970471739e28b301"
    )
    h512 = create_cipher("groestl", "", "Groestl-512")
    assert h512.digest(b"").hex() == (
        "6d3ad29d279110eef3adbd66de2a0345a77baede1557f5d099fce0c03d6dc2ba"
        "8e6d4a6633dfbd66053c20faa87d1a11f39a7fbe4a6c2f009801370308fc4ad8"
    )


def test_jh_official_sha3_kats():
    h256 = create_cipher("jh", "", "JH-256")
    assert h256.digest(b"").hex() == "46e64619c18bb0a92a5e87185a47eef83ca747b8fcc8e1412921357e326df434"
    assert h256.digest(b"abc").hex() == "924bc82f24a76d519d4f69493da7fa70dc88bdb6016b6d1cc1dcf7def15e9cdd"


def test_skein_official_sha3_kats():
    h256 = create_cipher("skein", "", "Skein-512-256")
    assert h256.digest(b"").hex() == "39ccc4554a8b31853b9de7a1fe638a24cce6b35a55f2431009e18780335d2621"
    h512 = create_cipher("skein", "", "Skein-512-512")
    assert h512.digest(b"").hex() == (
        "bc5b4c50925519c290cc634277ae3d6257212395cba733bbad37a4af0fa06af4"
        "1fca7903d06564fea7a2d3730dbdb80c1f85562dfcc070334ea4d1d9e72cba7a"
    )


def test_whirlpool_official_iso_kat():
    h = create_cipher("whirlpool", "", "Whirlpool")
    assert h.digest(b"").hex() == (
        "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a7"
        "3e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3"
    )


def test_streebog_official_rfc6986_kats():
    h256 = create_cipher("streebog", "", "Streebog-256")
    assert h256.digest(b"").hex() == "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb"
    h512 = create_cipher("streebog", "", "Streebog-512")
    assert h512.digest(b"").hex() == (
        "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7"
        "362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a"
    )


def test_lsh_official_ksx3262_kats():
    h256 = create_cipher("lsh", "", "LSH-256-256")
    assert h256.digest(b"abc").hex() == "5fbf365daea5446a7053c52b57404d77a07a5f48a1f7c1963a0898ba1b714741"
    h224 = create_cipher("lsh", "", "LSH-256-224")
    assert h224.digest(b"abc").hex() == "f7c53ba4034e708e74fba42e55997ca5126bb7623688f85342f73732"


def test_haraka_v2_official_tosc2016_kats():
    h256 = create_cipher("haraka", "", "Haraka-256v2")
    assert h256.digest(bytes(range(32))).hex() == "8027ccb87949774b78d0545fb72bf70c695c2a0923cbd47bba1159efbf2b2c1c"
    h512 = create_cipher("haraka", "", "Haraka-512v2")
    assert h512.digest(bytes(range(64))).hex() == "be7f723b4e80a99813b292287f306f625a6d57331cae5f34dd9277b0945be2aa"


def test_reinforced_concrete_deterministic_and_noncollision():
    h = create_cipher("reinforced-concrete", "", "ReinforcedConcrete-BN254")
    d0 = h.digest(b"")
    d1 = h.digest(b"abc")
    assert len(d0) == 32 and len(d1) == 32
    assert d0 != d1
    assert h.digest(b"abc") == d1


def test_sqlite_kb_contains_89_ciphers_and_refreshed_sota():
    conn = connect()
    cipher_slugs = {r["slug"] for r in conn.execute("SELECT slug FROM ciphers").fetchall()}
    assert len(cipher_slugs) >= 89
    for slug in NEW_13_SLUGS:
        assert slug in cipher_slugs
        atk_count = conn.execute("SELECT COUNT(*) FROM attacks WHERE cipher_slug=?", (slug,)).fetchone()[0]
        assert atk_count >= 1, f"missing attack benchmark for {slug}"
        tv_rows = conn.execute(
            "SELECT variant, key_hex, iv_hex, plaintext_hex, ciphertext_hex FROM test_vectors WHERE cipher_slug=?",
            (slug,),
        ).fetchall()
        assert len(tv_rows) >= 1, f"missing test vector for {slug}"
        for tv in tv_rows:
            c = create_cipher(slug, tv["key_hex"] or "", tv["variant"], tv["iv_hex"] or "")
            assert c.encrypt_hex(tv["plaintext_hex"] or "") == tv["ciphertext_hex"]

    # Verify refreshed SOTA entries exist in SQLite
    refreshed_checks = [
        ("griffin", "eprint-2024-347-freelunch", 7),
        ("poseidon2", "eprint-2025-2040-algebraic-cheaplunch", 12),
        ("chaskey", "eprint-2021-820-chaskey-serpent-dl", 7),
        ("lowmc", "m47-lowmc-2021-2024-algebraic", 4),
        ("midori", "m47-todo2016-midori64-invariant", 16),
        ("skinny", "m47-boura2023-skinny-25r-sk", 25),
        ("deoxys-bc", "m47-deoxys384-2023-rectangle", 14),
        ("gimli", "m47-liu2020-gimli-hash-12r", 12),
        ("ascon", "m47-qin2023-ascon-hash-mitm", 4),
        ("serpent", "m47-dunkelman2008-serpent-12r", 12),
        ("camellia", "m47-camellia256-14r-id", 14),
        ("clefia", "eprint-2014-699", 15),
        ("kuznyechik", "m47-kuznyechik-7r-multiset", 7),
        ("simeck", "m47-simeck64-35r-clustering", 35),
        ("snow-v", "m47-shi2022-snowv-correlation", 16),
    ]
    for slug, src, expected_rounds in refreshed_checks:
        row = conn.execute(
            "SELECT MAX(COALESCE(rounds_broken, distinguisher_rounds)) AS best_r "
            "FROM attacks WHERE cipher_slug=? AND source_slug=?",
            (slug, src),
        ).fetchone()
        assert row is not None and row["best_r"] is not None, f"missing refreshed SOTA row {slug}/{src}"
        assert row["best_r"] == expected_rounds

    # Ensure zero error-level KB validation issues
    errors = [w for w in validate(conn) if w["level"] == "error"]
    assert errors == [], f"KB validation errors: {errors}"
