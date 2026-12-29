"""Verification tests for the 60-cipher expansion (RC5, NOEKEON, Simeck, Kuznyechik)
and the 80 new live-verified paper reproductions + SKILL.md files (#81-#160).
"""

from __future__ import annotations

from pathlib import Path

from symagent.analysis import frontier_ciphers as fc
from symagent.analysis.paper_repro_batch3 import REPRODUCTIONS_BATCH3
from symagent.analysis.paper_repro_batch4 import REPRODUCTIONS_BATCH4
from symagent.analysis.paper_repro_suite import (
    REPRODUCTIONS,
    reproduction_stats,
    run_reproduction,
    run_reproduction_batch,
)
from symagent.ciphers import create_cipher, supported
from symagent.config import ROOT


def test_60_ciphers_and_new_standards_kats():
    ciphers = supported()
    assert len(ciphers) >= 60
    for slug in ("rc5", "noekeon", "simeck", "kuznyechik"):
        assert slug in ciphers

    # RC5-32/12/16 RFC 2040
    rc5 = create_cipher("rc5", "00" * 16)
    ct = rc5.encrypt_block(bytes(8))
    assert ct.hex() == "21a5dbee154b8f6d"
    assert rc5.decrypt_block(ct) == bytes(8)

    # NOEKEON Direct Mode NESSIE
    nk = create_cipher("noekeon", "00" * 16)
    ct_nk = nk.encrypt_block(bytes(16))
    assert ct_nk.hex() == "b1656851699e29fa24b70148503d2dfc"
    assert nk.decrypt_block(ct_nk) == bytes(16)

    # Simeck32/64 CHES 2015
    smk = create_cipher("simeck", "1918111009080100", variant="Simeck32/64")
    ct_s = smk.encrypt_block(bytes.fromhex("65656877"))
    assert ct_s.hex() == "770d2c76"
    assert smk.decrypt_block(ct_s) == bytes.fromhex("65656877")

    # Kuznyechik GOST R 34.12-2015 / RFC 7801
    kz = create_cipher("kuznyechik", "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
    pt_k = bytes.fromhex("1122334455667700ffeeddccbbaa9988")
    ct_k = kz.encrypt_block(pt_k)
    assert ct_k.hex() == "7f679d90bebc24305a468d42b9d4edcd"
    assert kz.decrypt_block(ct_k) == pt_k


def test_new_frontier_cipher_analyzers():
    assert fc.analyze_rc5_diff(rounds=3, samples=32)["verified"] is True
    assert fc.analyze_noekeon_structure(rounds=3, samples=32)["verified"] is True
    assert fc.analyze_simeck_diff(rounds=4, samples=32)["verified"] is True
    assert fc.analyze_kuznyechik_components()["verified"] is True


def test_80_new_reproductions_and_skill_md_files():
    assert len(REPRODUCTIONS_BATCH3) == 40
    assert len(REPRODUCTIONS_BATCH4) == 40
    assert len(REPRODUCTIONS) >= 160

    stats = reproduction_stats()
    assert stats["total_reproductions"] >= 160
    assert stats["unique_ciphers_covered"] >= 30

    batch_res = run_reproduction_batch(cipher="simeck")
    assert batch_res["verified"] is True
    assert batch_res["total_selected"] >= 4

    skills_dir = Path(ROOT) / "kb" / "skills"
    for batch in (REPRODUCTIONS_BATCH3, REPRODUCTIONS_BATCH4):
        for slug, meta in batch.items():
            res = run_reproduction(slug)
            assert res["verified"] is True, f"reproduction failed: {slug} -> {res}"
            canonical_slug = res["paper_slug"]
            canonical_skill = res["skill_name"]
            skill_md = skills_dir / canonical_skill / "SKILL.md"
            assert skill_md.is_file(), f"missing SKILL.md for {canonical_slug}: {skill_md}"
            text = skill_md.read_text(encoding="utf-8")
            assert canonical_slug in text
            assert f"name: {canonical_skill}" in text
