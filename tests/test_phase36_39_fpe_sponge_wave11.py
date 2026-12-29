"""Phase 36-39 Tests: 12-Point Deep Forensic KB Auditor, FPE Lab (#43/MCP #35),
Sponge/ZK Lab (#44/MCP #36), and Wave-11 (280 Ciphers / 920 Papers / 205 Standards / 135 Templates).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import yaml
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from symagent import ciphers as ciphers_pkg, copilot, db, kb, mcp_server, web_console
from symagent.agent import tools as agent_tools
from symagent.analysis import (
    fpe_cryptanalysis_lab,
    kb_freshness_auditor,
    paper_repro_batch28,
    paper_repro_suite,
    sponge_zk_cryptanalysis_lab,
)
from symagent.ciphers.aes_cbc_cts import aes_cbc_cts_decrypt, aes_cbc_cts_encrypt
from symagent.ciphers.aes_ige import aes_ige_decrypt, aes_ige_encrypt
from symagent.ciphers.aes_pcbc import aes_pcbc_decrypt, aes_pcbc_encrypt
from symagent.ciphers.aria_cfb import aria_cfb_decrypt, aria_cfb_encrypt
from symagent.ciphers.aria_ofb import aria_ofb_crypt
from symagent.ciphers.camellia_cfb import camellia_cfb_decrypt, camellia_cfb_encrypt
from symagent.ciphers.camellia_ofb import camellia_ofb_crypt
from symagent.ciphers.hkdf_sha224 import hkdf_sha224
from symagent.ciphers.hmac_sha3_512 import hmac_sha3_512
from symagent.ciphers.pbkdf2_sha384 import pbkdf2_sha384
from symagent.ciphers.seed_cmac import seed_cmac
from symagent.ciphers.seed_ctr import seed_ctr_crypt
from symagent.ciphers.sha3_384 import Sha3_384Hash
from symagent.ciphers.sha3_512 import Sha3_512Hash
from symagent.ciphers.zuc_eia3 import zuc_128_eia3
from symagent.config import KB_DIR
from symagent.web.app import create_app


def _build_temp_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "symagent_phase36_39_test.sqlite3"
    conn = db.init_db(db_path)
    kb.ingest_all(conn)
    conn.close()
    return db_path


def test_phase36_12point_deep_forensic_kb_audit(tmp_path: Path) -> None:
    db_path = _build_temp_db(tmp_path)
    res = kb_freshness_auditor.run_kb_freshness_audit(db_path=db_path)
    assert res["all_verified"] is True, res
    assert res["checks_passed"] >= 12
    assert res["checks_passed"] == res["checks_total"]
    assert res["total_issues"] == 0
    assert res["checks"]["cipher_specs"]["total"] >= 280
    assert res["checks"]["standards_freshness"]["total"] >= 205
    assert res["checks"]["papers_metadata_and_dedup"]["total"] >= 920
    assert res["checks"]["code_templates"]["total"] >= 135
    assert res["checks"]["placeholder_authors_and_abstracts"]["passed"] is True
    assert res["checks"]["canonical_id_dedup"]["passed"] is True
    assert res["checks"]["standards_hygiene_and_ids"]["passed"] is True
    assert res["checks"]["three_way_skill_and_receipt_sync"]["passed"] is True

    # Verify specific Phase 36 forensic repairs remain intact
    stds = yaml.safe_load((KB_DIR / "standards" / "standards.yaml").read_text(encoding="utf-8"))["standards"]
    by_slug = {s["slug"]: s for s in stds}
    assert by_slug["iso-iec-29167-21"]["year"] == 2018
    assert by_slug["iso-iec-29167-22"]["year"] == 2018
    assert by_slug["iso-iec-29167-21"]["url"] != by_slug["iso-iec-29167-22"]["url"]
    assert "CRYPTO 2011" in by_slug["photon-spec"]["standard_id"]
    assert "RFC 10032" in by_slug["ietf-cfrg-aegis"]["standard_id"]
    assert by_slug["rfc-2202-hmac-sha1"]["status"] == "legacy"

    # RC6 benchmark upgraded to FSE 2000 knudsen2000rc6
    frontier = yaml.safe_load((KB_DIR / "benchmarks" / "frontier-2026-complete.yaml").read_text(encoding="utf-8"))["attacks"]
    rc6_rows = [a for a in frontier if a.get("cipher_slug") == "rc6"]
    assert rc6_rows and all(a["source_slug"] == "knudsen2000rc6" for a in rc6_rows)


def test_phase37_fpe_lab_all_surfaces(tmp_path: Path) -> None:
    res = fpe_cryptanalysis_lab.run_fpe_cryptanalysis_lab("all")
    assert res["all_verified"] is True
    assert res["labs_verified"] == 4 and res["labs_total"] == 4
    assert res["labs"]["ff3_slide_vs_ff1"]["ff3_slide_probability"] == 1.0
    assert res["labs"]["small_domain_feistel"]["r3_z_score_vs_ideal_prp"] > 3.5
    assert res["labs"]["swap_or_not_cycle_walk"]["swap_or_not_exact_bijection"] is True
    assert res["labs"]["ff1_sp80038gr1_audit"]["official_kats_exact"] is True

    # MCP #35 & Agent Engine #43
    mcp_names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_fpe_cryptanalysis_lab" in mcp_names
    mcp_res = mcp_server.call_tool("symagent_fpe_cryptanalysis_lab", {"mode": "ff1_sp80038gr1_audit"})
    assert mcp_res["all_verified"] is True

    schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    assert "fpe_cryptanalysis_lab" in schema["function"]["parameters"]["properties"]["primitive"]["enum"]

    # Web UI + API + Workbench + Copilot
    db_path = _build_temp_db(tmp_path)
    app = create_app(db_path)
    client = app.test_client()
    assert client.get("/fpe-lab").status_code == 200
    r_json = client.get("/api/fpe-lab.json?mode=ff3_slide_vs_ff1")
    assert r_json.status_code == 200 and r_json.get_json()["all_verified"] is True

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        wb = web_console.run_workbench_action(conn, "fpe_cryptanalysis_lab", {"mode": "ff1_sp80038gr1_audit"})
        assert wb["ok"] is True
        info, steps = copilot.build_autonomous_plan(conn, "运行 FPE FF3 滑动攻击与 SP 800-38G 小域分析")
        assert "fpe_lab" in info["intents"]
        assert any(s["arguments"].get("primitive") == "fpe_cryptanalysis_lab" for s in steps)
    finally:
        conn.close()

    # CLI fpe-lab --json
    proc = subprocess.run(
        [sys.executable, "-m", "symagent", "fpe-lab", "--mode", "ff1_sp80038gr1_audit", "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(proc.stdout)["all_verified"] is True


def test_phase38_sponge_zk_lab_all_surfaces(tmp_path: Path) -> None:
    res = sponge_zk_cryptanalysis_lab.run_sponge_zk_cryptanalysis_lab("all")
    assert res["all_verified"] is True
    assert res["labs_verified"] == 4 and res["labs_total"] == 4
    assert res["labs"]["sponge_domain_separation"]["modes_tested"] == 15
    assert res["labs"]["chi_cube_and_linear_structure"]["ascon_3r_balanced_bits"] == 320
    assert res["labs"]["char_p_integral_zk_matrix"]["zk_primitives_count"] == 7
    assert res["labs"]["sponge_generic_quantum_bounds"]["count"] == 12

    # MCP #36 & Agent Engine #44
    mcp_names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_sponge_zk_lab" in mcp_names
    assert len(mcp_server.MCP_TOOLS) >= 36
    mcp_res = mcp_server.call_tool("symagent_sponge_zk_lab", {"mode": "sponge_generic_quantum_bounds"})
    assert mcp_res["all_verified"] is True

    schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    assert "sponge_zk_cryptanalysis_lab" in schema["function"]["parameters"]["properties"]["primitive"]["enum"]

    # Web UI + API + Workbench + Copilot
    db_path = _build_temp_db(tmp_path)
    app = create_app(db_path)
    client = app.test_client()
    assert client.get("/sponge-lab").status_code == 200
    r_json = client.get("/api/sponge-lab.json?mode=sponge_domain_separation")
    assert r_json.status_code == 200 and r_json.get_json()["all_verified"] is True

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        wb = web_console.run_workbench_action(conn, "sponge_zk_cryptanalysis_lab", {"mode": "sponge_generic_quantum_bounds"})
        assert wb["ok"] is True
        info, steps = copilot.build_autonomous_plan(conn, "执行海绵域分离与特征p积分 ZK 矩阵审计")
        assert "sponge_zk_lab" in info["intents"]
        assert any(s["arguments"].get("primitive") == "sponge_zk_cryptanalysis_lab" for s in steps)
    finally:
        conn.close()

    # CLI sponge-lab --json
    proc = subprocess.run(
        [sys.executable, "-m", "symagent", "sponge-lab", "--mode", "sponge_generic_quantum_bounds", "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(proc.stdout)["all_verified"] is True


def test_phase39_wave11_all_15_ciphers_and_batch28() -> None:
    # 1. 3GPP TS 35.223 128-EIA3 Test Set 1 exact c8a9595e
    assert zuc_128_eia3(bytes(16), 0, 0, 0, bytes(4), bit_length=1).hex() == "c8a9595e"

    # 2. RFC 3962 AES-128-CBC-CTS 17-byte official vector
    ct17 = aes_cbc_cts_encrypt(b"chicken teriyaki", bytes(16), b"I would like the ")
    assert ct17.hex() == "c6353568f2bf8cb4d8a580362da7ff7f97"
    assert aes_cbc_cts_decrypt(b"chicken teriyaki", bytes(16), ct17) == b"I would like the "

    # 3-4. AES-IGE & AES-PCBC (Kohl 1989 2-block swap cancellation)
    k = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    iv16 = bytes(16)
    iv32 = bytes(range(32))
    pt48 = b"BLOCK0_16BYTES!!BLOCK1_16BYTES!!BLOCK2_16BYTES!!"
    ct_ige = aes_ige_encrypt(k, iv32, pt48)
    assert aes_ige_decrypt(k, iv32, ct_ige) == pt48
    ct_pcbc = aes_pcbc_encrypt(k, iv16, pt48)
    dec_swap = aes_pcbc_decrypt(k, iv16, ct_pcbc[16:32] + ct_pcbc[0:16] + ct_pcbc[32:48])
    assert dec_swap[32:48] == pt48[32:48] and dec_swap[0:32] != pt48[0:32]

    # 5-9. FIPS 202 SHA3-384/512, HMAC-SHA3-512, HKDF-SHA224, PBKDF2-SHA384
    assert Sha3_384Hash().digest(b"abc") == hashlib.sha3_384(b"abc").digest()
    assert Sha3_512Hash().digest(b"abc") == hashlib.sha3_512(b"abc").digest()
    assert hmac_sha3_512(bytes(72), b"abc") == hmac.new(bytes(72), b"abc", hashlib.sha3_512).digest()
    assert hkdf_sha224(b"\x0b" * 22, salt=b"\x00\x01", info=b"ctx", length=32) == HKDF(
        algorithm=hashes.SHA224(), length=32, salt=b"\x00\x01", info=b"ctx"
    ).derive(b"\x0b" * 22)
    assert pbkdf2_sha384(b"pw", b"salt", iterations=100, dklen=48) == hashlib.pbkdf2_hmac("sha384", b"pw", b"salt", 100, dklen=48)

    # 10-15. Camellia/ARIA CFB & OFB + SEED CTR & CMAC
    msg = b"Wave11-International-Modes-32B!!"
    assert camellia_cfb_encrypt(k, iv16, msg) == Cipher(algorithms.Camellia(k), modes.CFB(iv16)).encryptor().update(msg)
    assert camellia_cfb_decrypt(k, iv16, camellia_cfb_encrypt(k, iv16, msg)) == msg
    assert camellia_ofb_crypt(k, iv16, msg) == Cipher(algorithms.Camellia(k), modes.OFB(iv16)).encryptor().update(msg)
    assert aria_cfb_decrypt(k, iv16, aria_cfb_encrypt(k, iv16, msg)) == msg
    assert aria_ofb_crypt(k, iv16, aria_ofb_crypt(k, iv16, msg)) == msg
    assert seed_ctr_crypt(k, iv16, seed_ctr_crypt(k, iv16, msg)) == msg
    assert len(seed_cmac(k, msg)) == 16 and seed_cmac(k, msg) != seed_cmac(k, b"")

    supported = set(ciphers_pkg.supported())
    for slug in (
        "zuc-eia3", "aes-cbc-cts", "aes-ige", "aes-pcbc",
        "sha3-384", "sha3-512", "hmac-sha3-512", "hkdf-sha224", "pbkdf2-sha384",
        "camellia-cfb", "camellia-ofb", "aria-cfb", "aria-ofb", "seed-ctr", "seed-cmac",
    ):
        assert slug in supported

    # Batch-28 registry & sample live reproductions
    assert len(paper_repro_batch28.REPRODUCTIONS_BATCH28) == 47
    assert len(paper_repro_suite.REPRODUCTIONS) >= 920
    for slug in ("fuhr2010eia3", "raeburn2005rfc3962-cts", "kohl1989kerberos-pcbc", "albrecht2022telegram-sp", "beyne2026aradi-tosc", "jahandideh2025ascon-masking-tches"):
        r = paper_repro_suite.run_reproduction(slug)
        assert r["verified"] is True
