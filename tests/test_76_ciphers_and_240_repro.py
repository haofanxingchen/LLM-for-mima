"""Verification tests for the 10 new hot standard/candidate ciphers (66 -> 76 total)
and the 80 new live-verified paper reproductions + SKILL.md files (#161-#240).
"""

from __future__ import annotations

from pathlib import Path

from symagent.analysis import frontier_ciphers as fc
from symagent.analysis.paper_repro_batch5 import REPRODUCTIONS_BATCH5
from symagent.analysis.paper_repro_batch6 import REPRODUCTIONS_BATCH6
from symagent.analysis.paper_repro_suite import REPRODUCTIONS, run_reproduction
from symagent.ciphers import create_cipher, supported
from symagent.config import ROOT


def test_76_ciphers_supported_and_10_new_kats():
    ciphers = supported()
    assert len(ciphers) >= 76
    for slug in (
        "aes-gcm-siv", "xchacha20", "kangarootwelve", "xoodyak",
        "rc6", "magma", "twofish", "seed", "griffin", "rescue-prime",
    ):
        assert slug in ciphers

    assert create_cipher("aes-gcm-siv", "01" + "00" * 15, nonce_hex="03" + "00" * 11).encrypt_hex("") == "dc20e2d83f25705bb49e439eca56de25"
    assert create_cipher("kangarootwelve", "", variant="KT128").digest(b"").hex() == "1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5"
    assert create_cipher("xoodyak", "").digest(b"").hex() == "ea152f2b47bce24efb66c479d4adf17bd324d806e85ff75ee369ee50dc8f8bd1"
    assert create_cipher("rc6", "00" * 16).encrypt_block(bytes(16)).hex() == "8fc3a53656b1f778c129df4e9848a41e"
    assert create_cipher("magma", "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").encrypt_block(bytes.fromhex("fedcba9876543210")).hex() == "4ee901e5c2d8ca3d"
    assert create_cipher("twofish", "00" * 16).encrypt_block(bytes(16)).hex() == "9f589f5cf6122c32b6bfec2f2ae8c35a"
    assert create_cipher("seed", "00" * 16).encrypt_block(bytes.fromhex("000102030405060708090a0b0c0d0e0f")).hex() == "5ebac6e0054e166819aff1cc6d346cdb"


def test_10_new_frontier_analyzers():
    assert fc.analyze_aes_gcm_siv_misuse()["verified"] is True
    assert fc.analyze_xchacha20_diff()["verified"] is True
    assert fc.analyze_kangarootwelve_tree()["verified"] is True
    assert fc.analyze_xoodyak_cyclist()["verified"] is True
    assert fc.analyze_rc6_diff(rounds=3, samples=16)["verified"] is True
    assert fc.analyze_magma_sboxes()["verified"] is True
    assert fc.analyze_twofish_structure(rounds=3, samples=16)["verified"] is True
    assert fc.analyze_seed_avalanche(samples=16)["verified"] is True
    assert fc.analyze_griffin_algebraic(rounds=3, samples=4)["verified"] is True
    assert fc.analyze_rescue_prime_algebraic(rounds=3, samples=4)["verified"] is True


def test_80_new_reproductions_batch5_6_and_skills():
    assert len(REPRODUCTIONS_BATCH5) == 40
    assert len(REPRODUCTIONS_BATCH6) == 40
    assert len(REPRODUCTIONS) >= 240

    skills_dir = Path(ROOT) / "kb" / "skills"
    for batch in (REPRODUCTIONS_BATCH5, REPRODUCTIONS_BATCH6):
        for slug, meta in batch.items():
            res = run_reproduction(slug)
            assert res["verified"] is True, f"reproduction failed: {slug} -> {res}"
            canonical_slug = res["paper_slug"]
            canonical_skill = res["skill_name"]
            skill_md = skills_dir / canonical_skill / "SKILL.md"
            assert skill_md.is_file(), f"missing SKILL.md for {canonical_slug} (via {slug})"
            txt = skill_md.read_text(encoding="utf-8")
            assert canonical_slug in txt and "严格边界" in txt
