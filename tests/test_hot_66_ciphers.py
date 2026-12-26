"""Verification tests for the 6 hot standard/candidate ciphers (60 -> 66 total):
AES-GCM (NIST SP 800-38D), TurboSHAKE (IETF RFC 9861), BLAKE2b (RFC 7693),
TinyJAMBU (NIST LWC Finalist), Sparkle/Esch256 (NIST LWC Finalist), and
Anemoi (CRYPTO 2023 ZK/AO Candidate).
"""

from __future__ import annotations

from symagent.analysis import frontier_ciphers as fc
from symagent.ciphers import create_cipher, supported


def test_66_ciphers_supported_and_kats():
    ciphers = supported()
    assert len(ciphers) >= 66
    for slug in ("aes-gcm", "turboshake", "blake2b", "tinyjambu", "sparkle", "anemoi"):
        assert slug in ciphers

    # 1. AES-128-GCM NIST SP 800-38D TC1
    g = create_cipher("aes-gcm", "00" * 16, nonce_hex="00" * 12)
    assert g.encrypt_hex("") == "58e2fccefa7e3061367f1d57a4e7455a"

    # 2. TurboSHAKE128 RFC 9861 empty message
    ts = create_cipher("turboshake", "", variant="TurboSHAKE128")
    assert ts.digest(b"").hex() == "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c"

    # 3. BLAKE2b-512 RFC 7693 'abc'
    b2b = create_cipher("blake2b", "")
    assert b2b.digest(b"abc").hex().startswith("ba80a53f981c4d0d6a2797b69f12f6e9")

    # 4. TinyJAMBU-128 NIST LWC Finalist v2 roundtrip
    tj = create_cipher("tinyjambu", "000102030405060708090a0b0c0d0e0f", nonce_hex="000102030405060708090a0b")
    ct = tj.encrypt_bytes(b"hello-lwc")
    assert tj.decrypt_bytes(ct) == b"hello-lwc"

    # 5. Sparkle / Esch256 NIST LWC Finalist empty message
    sp = create_cipher("sparkle", "")
    assert sp.digest(b"").hex() == "c0e815d78b875dc768c6c8b3afa51987cd69e5c087d387368628a511cfad5730"

    # 6. Anemoi-Goldilocks-t4 exact forward/inverse bijection
    an = create_cipher("anemoi", "")
    pt = bytes(range(32))
    assert an.decrypt_block(an.encrypt_block(pt)) == pt


def test_6_new_frontier_analyzers():
    assert fc.analyze_aes_gcm_forbidden()["verified"] is True
    assert fc.analyze_turboshake_diff(rounds=2, samples=8)["verified"] is True
    assert fc.analyze_blake2b_diff(rounds=2, samples=16)["verified"] is True
    assert fc.analyze_tinyjambu_diff(steps=128, samples=16)["verified"] is True
    assert fc.analyze_sparkle_diff(steps=3, samples=16)["verified"] is True
    assert fc.analyze_anemoi_algebraic(rounds=3, samples=8)["verified"] is True
