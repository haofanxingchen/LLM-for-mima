"""Phase 40-41 Tests: 300-Cipher Milestone, Engine #45 / MCP #37 Telecom/KDF/Wide-Block Lab,
Wave-12 50-Paper Batch-29 Reproductions (970 Papers / 215 Standards / 145 Templates),
12-Point Deep Forensic KB Audit (0 issues), and Benchmark Exp 16 (16/16 Suite).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from symagent import ciphers as ciphers_pkg, copilot, db, kb, mcp_server, web_console
from symagent.agent import tools as agent_tools
from symagent.analysis import (
    kb_freshness_auditor,
    paper_repro_batch29,
    paper_repro_suite,
    telecom_kdf_mode_lab,
)
from symagent.ciphers.aes_ff3_1 import ff3_1_decrypt_str, ff3_1_encrypt_str
from symagent.ciphers.ascon_prf import ascon_prf
from symagent.ciphers.ascon_prfshort import ascon_prfshort
from symagent.ciphers.blowfish_cbc import blowfish_cbc_decrypt, blowfish_cbc_encrypt
from symagent.ciphers.des_cbc import des_cbc_decrypt, des_cbc_encrypt
from symagent.ciphers.halfsiphash import halfsiphash_2_4
from symagent.ciphers.hkdf_sha3_256 import hkdf_sha3_256
from symagent.ciphers.hmac_sha3_224 import hmac_sha3_224
from symagent.ciphers.hmac_sha3_384 import hmac_sha3_384
from symagent.ciphers.kasumi_f9 import kasumi_f9
from symagent.ciphers.pbkdf2_sha224 import pbkdf2_sha224
from symagent.ciphers.pbkdf2_sm3 import pbkdf2_sm3
from symagent.ciphers.rijndael_256 import Rijndael256Cipher
from symagent.ciphers.serpent_cbc import serpent_cbc_decrypt, serpent_cbc_encrypt
from symagent.ciphers.sm4_cbc_cts import sm4_cbc_cts_decrypt, sm4_cbc_cts_encrypt
from symagent.ciphers.snow_3g_uia2 import snow3g_uia2
from symagent.ciphers.tdes_cbc import tdes_cbc_decrypt, tdes_cbc_encrypt
from symagent.ciphers.threefish_1024 import Threefish1024Cipher
from symagent.ciphers.twofish_cbc import twofish_cbc_decrypt, twofish_cbc_encrypt
from symagent.ciphers.xxtea import xxtea_decrypt, xxtea_encrypt
from symagent.web.app import create_app


def _build_temp_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "symagent_phase40_41_test.sqlite3"
    conn = db.init_db(db_path)
    kb.ingest_all(conn)
    conn.close()
    return db_path


def test_phase40_engine45_telecom_kdf_mode_lab_all_surfaces(tmp_path: Path) -> None:
    res = telecom_kdf_mode_lab.run_telecom_kdf_mode_lab("all")
    assert res["all_verified"] is True
    assert res["labs_verified"] == 4 and res["labs_total"] == 4
    assert res["labs"]["telecom_mac_trilogy"]["kasumi_f9_ts35203_ts1"] == "f63bd72c"
    assert res["labs"]["telecom_mac_trilogy"]["zuc_eia3_ts35223_ts1"] == "c8a9595e"
    assert res["labs"]["telecom_mac_trilogy"]["eia3_fixed_iv_3query_forgery_succeeded"] is True
    assert res["labs"]["legacy_mode_flaws"]["pcbc_kohl1989_swap_cancelled"] is True
    assert res["labs"]["legacy_mode_flaws"]["ige_1bit_corrupted_blocks"] == 4
    assert res["labs"]["hmac_kdf_equivalence"]["kmac128_immune_to_key_compression_equiv"] is True
    assert res["labs"]["hmac_kdf_equivalence"]["kdf_all_distinct"] is True
    assert 90 <= res["labs"]["wide_block_and_xxtea"]["rijndael_256_avalanche_hd"] <= 166
    assert 430 <= res["labs"]["wide_block_and_xxtea"]["threefish_1024_avalanche_hd"] <= 594

    # MCP #37 & Agent Engine #45
    mcp_names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_telecom_kdf_lab" in mcp_names
    assert len(mcp_server.MCP_TOOLS) >= 37
    mcp_res = mcp_server.call_tool("symagent_telecom_kdf_lab", {"mode": "telecom_mac_trilogy"})
    assert mcp_res["all_verified"] is True

    schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    enum_vals = schema["function"]["parameters"]["properties"]["primitive"]["enum"]
    assert "telecom_kdf_mode_lab" in enum_vals
    assert len(enum_vals) >= 45

    # Flask Web UI + API + Workbench + Copilot
    db_path = _build_temp_db(tmp_path)
    app = create_app(db_path)
    client = app.test_client()
    page = client.get("/telecom-kdf-lab")
    assert page.status_code == 200
    assert "f63bd72c" in page.get_data(as_text=True)
    r_json = client.get("/api/telecom-kdf-lab.json?mode=hmac_kdf_equivalence")
    assert r_json.status_code == 200 and r_json.get_json()["all_verified"] is True

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        wb = web_console.run_workbench_action(conn, "telecom_kdf_mode_lab", {"mode": "wide_block_and_xxtea"})
        assert wb["ok"] is True
        info, steps = copilot.build_autonomous_plan(conn, "测试 kasumi-f9、sweet32 和 hmac等价 超长密钥")
        assert "telecom_kdf_lab" in info["intents"]
        assert any(s["arguments"].get("primitive") == "telecom_kdf_mode_lab" for s in steps)
    finally:
        conn.close()

    # CLI smoke test
    proc = subprocess.run(
        [sys.executable, "-m", "symagent.cli", "telecom-kdf-lab", "--mode", "telecom_mac_trilogy", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    cli_data = json.loads(proc.stdout)
    assert cli_data["all_verified"] is True


def test_phase41_wave12_all_20_ciphers_and_300_cipher_milestone() -> None:
    wave12_slugs = [
        "snow-3g-uia2", "kasumi-f9", "ascon-prf", "ascon-prfshort", "xxtea",
        "halfsiphash", "rijndael-256", "threefish-1024", "aes-ff3-1", "sm4-cbc-cts",
        "hmac-sha3-224", "hmac-sha3-384", "hkdf-sha3-256", "pbkdf2-sha224", "pbkdf2-sm3",
        "des-cbc", "3des-cbc", "blowfish-cbc", "twofish-cbc", "serpent-cbc",
    ]
    implemented = set(ciphers_pkg.supported())
    assert len(implemented) >= 300
    for s in wave12_slugs:
        assert s in implemented, f"Missing Wave-12 cipher in supported(): {s}"

    # Bit-exact official vectors & independent cross-checks
    ik = bytes.fromhex("2bd6459f82c5b300952c49104881ff48")
    msg = bytes.fromhex("6b227737296f393c8079353edc87e2e805d2ec49a4f2d8e0")
    assert kasumi_f9(ik, 0x38A6F056, 0x05D2EC49, 0, msg, bit_length=189).hex() == "f63bd72c"
    assert len(snow3g_uia2(ik, 0x38A6F056, 0x05D2EC49, 0, msg, bit_length=189)) == 4

    k_aprf = bytes.fromhex("90ae1b0b05f651fa1deeb78c5c701e20")
    assert ascon_prf(k_aprf, b"abc", out_len=32).hex().startswith("4198e92c3f210c7b")
    assert len(ascon_prfshort(k_aprf, b"abc", tag_len=16)) == 16

    k16 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    iv16 = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
    assert xxtea_decrypt(k16, xxtea_encrypt(k16, bytes(16))) == bytes(16)
    assert len(halfsiphash_2_4(bytes(8), b"test", out_len=8)) == 8
    rij = Rijndael256Cipher(bytes(32))
    assert rij.decrypt_block(rij.encrypt_block(bytes(range(32)))) == bytes(range(32))
    tf = Threefish1024Cipher(bytes(range(128)), bytes(range(16)))
    assert tf.decrypt_block(tf.encrypt_block(bytes(range(128)))) == bytes(range(128))

    k_ff3 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    t_ff3 = bytes.fromhex("cbd0928097956400")
    c_ff3 = ff3_1_encrypt_str(k_ff3, t_ff3, "012345678901234567", radix=10)
    assert ff3_1_decrypt_str(k_ff3, t_ff3, c_ff3, radix=10) == "012345678901234567"

    pt_cts = b"SM4-CBC-CS3-21-Bytes!"
    ct_cts = sm4_cbc_cts_encrypt(k16, iv16, pt_cts)
    assert len(ct_cts) == len(pt_cts) and sm4_cbc_cts_decrypt(k16, iv16, ct_cts) == pt_cts

    assert hmac_sha3_224(b"k", b"m") == hmac.new(b"k", b"m", hashlib.sha3_224).digest()
    assert hmac_sha3_384(b"k", b"m") == hmac.new(b"k", b"m", hashlib.sha3_384).digest()
    assert len(hkdf_sha3_256(b"ikm", salt=b"salt", info=b"i", length=32)) == 32
    assert pbkdf2_sha224(b"pw", b"salt", iterations=64, dklen=28) == hashlib.pbkdf2_hmac("sha224", b"pw", b"salt", 64, 28)
    assert len(pbkdf2_sm3(b"pw", b"salt", iterations=32, dklen=32)) == 32

    iv8 = bytes.fromhex("0123456789abcdef")
    assert des_cbc_decrypt(bytes(8), iv8, des_cbc_encrypt(bytes(8), iv8, b"DES8Byte")) == b"DES8Byte"
    assert tdes_cbc_decrypt(bytes(range(24)), iv8, tdes_cbc_encrypt(bytes(range(24)), iv8, b"3DES8Byt")) == b"3DES8Byt"
    assert blowfish_cbc_decrypt(k16, iv8, blowfish_cbc_encrypt(k16, iv8, b"Blowfish")) == b"Blowfish"
    assert twofish_cbc_decrypt(k16, iv16, twofish_cbc_encrypt(k16, iv16, b"Twofish16ByteBlk")) == b"Twofish16ByteBlk"
    assert serpent_cbc_decrypt(k16, iv16, serpent_cbc_encrypt(k16, iv16, b"Serpent16ByteBlk")) == b"Serpent16ByteBlk"


def test_phase41_batch29_reproductions_kb_audit_and_exp16(tmp_path: Path) -> None:
    assert len(paper_repro_batch29.REPRODUCTIONS_BATCH29) == 50
    assert len(paper_repro_suite.REPRODUCTIONS) >= 970

    # Sample-run 10 diverse Batch-29 reproductions live
    for slug in (
        "ferguson2000rijndael-fse",
        "etsi2000ts35201-f9",
        "wang2025smac-tosc",
        "avanzi2025vistrutah-tosc",
        "nageler2026zip-tosc",
        "hu2025mix-basis-crypto",
        "bernstein2025kyberslash-tches",
        "biryukov2025rx-modadd-tosc",
        "xiang2024simon-trunc-tosc",
        "yang2022dbct-tosc",
    ):
        r = paper_repro_suite.run_reproduction(slug)
        assert r["verified"] is True, slug

    # 12-point deep forensic KB audit passes 12/12 with 0 issues
    db_path = _build_temp_db(tmp_path)
    audit = kb_freshness_auditor.run_kb_freshness_audit(db_path=db_path)
    assert audit["all_verified"] is True, audit
    assert audit["checks_passed"] >= 12 and audit["checks_passed"] == audit["checks_total"]
    assert audit["total_issues"] == 0
    assert audit["checks"]["cipher_specs"]["total"] >= 300
    assert audit["checks"]["papers_metadata_and_dedup"]["total"] >= 970
    assert audit["checks"]["standards_freshness"]["total"] >= 215
    assert audit["checks"]["code_templates"]["total"] >= 145

    # Benchmark Exp 16 receipt + HTML rendering
    bench_json = Path("data/platform_research_benchmarks.json")
    assert bench_json.exists()
    bundle = json.loads(bench_json.read_text(encoding="utf-8"))
    exp16 = bundle.get("experiment_16_telecom_lab_and_300ciphers")
    assert exp16 is not None and exp16["all_verified"] is True
    assert exp16["kb_audit_12pt"]["ciphers"] >= 300

    app = create_app(db_path)
    client = app.test_client()
    bpage = client.get("/benchmarks-report")
    assert bpage.status_code == 200
    bhtml = bpage.get_data(as_text=True)
    assert any(marker in bhtml for marker in ("16 / 16", "17 / 17", "18 / 18", "19 / 19", "20 / 20", "21 / 21"))
    assert "exp16" in bhtml
