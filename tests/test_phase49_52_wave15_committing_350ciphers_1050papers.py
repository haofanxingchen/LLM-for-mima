"""Phase 49-52 Tests: Wave-15 350-Cipher Landmark, 1,050 Strictly Unique Papers,
Engine #48 / MCP #40 Committing AEAD ('Invisible Salamanders'), XTS & Key-Wrap Lab (/committing-lab),
Batch-32 Live Reproductions, Zero-Isolated Full Platform Graph + 16-Point Deep Forensic KB Audit,
and Benchmark Exp 19 (19/19 Suite).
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
    key_wrap_xts_committing_lab,
    paper_repro_batch32,
    paper_repro_suite,
)
from symagent.ciphers.aes_192_cbc import aes_192_cbc_decrypt, aes_192_cbc_encrypt
from symagent.ciphers.aes_192_ctr import aes_192_ctr_crypt
from symagent.ciphers.aes_192_gcm import aes_192_gcm_decrypt, aes_192_gcm_encrypt
from symagent.ciphers.aes_256_ccm import aes_256_ccm_decrypt, aes_256_ccm_encrypt
from symagent.ciphers.aes_256_cmac import aes_256_cmac
from symagent.ciphers.aes_256_eax import aes_256_eax_decrypt, aes_256_eax_encrypt
from symagent.ciphers.aes_256_ocb import aes_256_ocb_decrypt, aes_256_ocb_encrypt
from symagent.ciphers.aes_256_siv import aes_256_siv_decrypt, aes_256_siv_encrypt
from symagent.ciphers.aes_256_xts import aes_256_xts_decrypt, aes_256_xts_encrypt
from symagent.ciphers.hkdf_sha512_256 import hkdf_sha512_256
from symagent.ciphers.hmac_sha512_256 import hmac_sha512_256
from symagent.ciphers.kuznyechik_cfb import kuznyechik_cfb_decrypt, kuznyechik_cfb_encrypt
from symagent.ciphers.kuznyechik_ofb import kuznyechik_ofb_crypt
from symagent.ciphers.magma_cbc import magma_cbc_decrypt, magma_cbc_encrypt
from symagent.ciphers.magma_cfb import magma_cfb_decrypt, magma_cfb_encrypt
from symagent.ciphers.magma_ofb import magma_ofb_crypt
from symagent.ciphers.pbkdf2_sha512_256 import pbkdf2_sha512_256
from symagent.ciphers.serpent_gcm import serpent_gcm_decrypt, serpent_gcm_encrypt
from symagent.ciphers.sm4_kw import sm4_key_unwrap, sm4_key_wrap
from symagent.ciphers.twofish_gcm import twofish_gcm_decrypt, twofish_gcm_encrypt
from symagent.web.app import create_app


def _build_temp_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "symagent_phase49_52_test.sqlite3"
    conn = db.init_db(db_path)
    kb.ingest_all(conn)
    conn.close()
    return db_path


def test_phase50_engine48_committing_xts_kw_lab_all_surfaces(tmp_path: Path) -> None:
    res = key_wrap_xts_committing_lab.run_key_wrap_xts_committing_lab("all")
    assert res["all_verified"] is True
    assert res["labs_verified"] == 4 and res["labs_total"] == 4
    l1 = res["labs"]["aead_invisible_salamanders_committing_lab"]
    assert l1["aes_gcm_dual_key_decrypt_succeeded"] is True
    assert l1["ctx_gcm_rejects_wrong_key"] is True
    assert l1["ascon_aead128_rejects_wrong_key"] is True
    l2 = res["labs"]["xts_malleability_and_tweak_isolation_lab"]
    assert l2["xts_silent_block_splice_succeeded"] is True
    assert l2["aes256_gcm_rejects_splice"] is True and l2["aes256_siv_rejects_splice"] is True
    l3 = res["labs"]["rfc3394_key_wrap_integrity_lab"]
    assert l3["rfc3394_s41_official_exact"] is True
    assert l3["aes256_kw_1bit_tamper_caught"] == 100 and l3["sm4_kw_1bit_tamper_caught"] == 100
    l4 = res["labs"]["wave15_350cipher_pq_gost_parity"]
    assert l4["verified"] is True

    # MCP #40 & Agent Engine #48
    mcp_names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_committing_xts_kw_lab" in mcp_names
    assert len(mcp_server.MCP_TOOLS) >= 40
    mcp_res = mcp_server.call_tool("symagent_committing_xts_kw_lab", {"mode": "aead_invisible_salamanders_committing_lab"})
    assert mcp_res["all_verified"] is True

    schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    enum_vals = schema["function"]["parameters"]["properties"]["primitive"]["enum"]
    assert "key_wrap_xts_committing_lab" in enum_vals
    assert len(enum_vals) >= 48

    # Flask Web UI + API + Workbench + Copilot
    db_path = _build_temp_db(tmp_path)
    app = create_app(db_path)
    client = app.test_client()
    page = client.get("/committing-lab")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Invisible Salamanders" in html and "SM4-KW" in html
    r_json = client.get("/api/committing-lab.json?mode=rfc3394_key_wrap_integrity_lab")
    assert r_json.status_code == 200 and r_json.get_json()["all_verified"] is True

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        wb = web_console.run_workbench_action(conn, "key_wrap_xts_committing_lab", {"mode": "xts_malleability_and_tweak_isolation_lab"})
        assert wb["ok"] is True
        info, steps = copilot.build_autonomous_plan(conn, "测试 AES-GCM 隐形蝾螈多密钥承诺碰撞与全盘 XTS 篡改及 SM4-KW 封装")
        assert "committing_xts_kw_lab" in info["intents"]
        assert any(s["arguments"].get("primitive") == "key_wrap_xts_committing_lab" for s in steps)
    finally:
        conn.close()

    # CLI smoke test
    proc = subprocess.run(
        [sys.executable, "-m", "symagent.cli", "committing-lab", "--mode", "aead_invisible_salamanders_committing_lab", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["all_verified"] is True


def test_phase49_wave15_all_20_ciphers_and_350_landmark() -> None:
    wave15_slugs = [
        "aes-192-gcm", "aes-192-cbc", "aes-192-ctr",
        "aes-256-ccm", "aes-256-eax", "aes-256-ocb", "aes-256-cmac", "aes-256-xts", "aes-256-siv",
        "kuznyechik-ofb", "kuznyechik-cfb", "magma-cbc", "magma-ofb", "magma-cfb",
        "hmac-sha512-256", "hkdf-sha512-256", "pbkdf2-sha512-256",
        "serpent-gcm", "twofish-gcm", "sm4-kw",
    ]
    implemented = set(ciphers_pkg.supported())
    assert len(implemented) >= 350
    for s in wave15_slugs:
        assert s in implemented, f"Missing Wave-15 cipher in supported(): {s}"

    # NIST official vectors for AES-192-GCM TC8, AES-192-CBC/CTR, AES-256-CMAC Ex 9/10
    c8, t8 = aes_192_gcm_encrypt(bytes(24), bytes(12), bytes(16))
    assert c8.hex() == "98e7247c07f0fe411c267e4384b0f600" and t8.hex() == "2ff58d80033927ab8ef4d4587514f0fb"
    assert aes_192_gcm_decrypt(bytes(24), bytes(12), c8, t8) == bytes(16)

    k192 = bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b")
    k256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    iv_cbc = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    iv_ctr = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    assert aes_192_cbc_encrypt(k192, iv_cbc, pt).hex() == "4f021db243bc633d7178183a9fa071e8"
    assert aes_192_cbc_decrypt(k192, iv_cbc, aes_192_cbc_encrypt(k192, iv_cbc, pt)) == pt
    assert aes_192_ctr_crypt(k192, iv_ctr, pt).hex() == "1abc932417521ca24f2b0459fe7e6e0b"
    assert aes_256_cmac(k256, b"").hex() == "028962f61b7bf89efc6b551f4667d983"
    assert aes_256_cmac(k256, pt).hex() == "28a7023f452e8f82bd4bf28d8c37c35c"

    k64, k16, n12, n16 = bytes(range(64)), bytes(range(16)), bytes(range(12)), bytes(range(16))
    for enc, dec, key, nonce in (
        (aes_256_ccm_encrypt, aes_256_ccm_decrypt, k256, n12),
        (aes_256_eax_encrypt, aes_256_eax_decrypt, k256, n16),
        (aes_256_ocb_encrypt, aes_256_ocb_decrypt, k256, n12),
        (serpent_gcm_encrypt, serpent_gcm_decrypt, k16, n12),
        (twofish_gcm_encrypt, twofish_gcm_decrypt, k16, n12),
    ):
        c, t = enc(key, nonce, pt, aad=b"aad")
        assert dec(key, nonce, c, t, aad=b"aad") == pt

    assert aes_256_xts_decrypt(k64, n16, aes_256_xts_encrypt(k64, n16, pt + pt)) == pt + pt
    v, c = aes_256_siv_encrypt(k64, pt, [b"hdr"])
    assert aes_256_siv_decrypt(k64, v, c, [b"hdr"]) == pt
    assert sm4_key_unwrap(k16, sm4_key_wrap(k16, pt)) == pt

    kuz_k = bytes.fromhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
    assert kuznyechik_ofb_crypt(kuz_k, iv_cbc, kuznyechik_ofb_crypt(kuz_k, iv_cbc, pt)) == pt
    assert kuznyechik_cfb_decrypt(kuz_k, iv_cbc, kuznyechik_cfb_encrypt(kuz_k, iv_cbc, pt)) == pt
    assert magma_cbc_decrypt(kuz_k, iv_cbc[:8], magma_cbc_encrypt(kuz_k, iv_cbc[:8], pt)) == pt
    assert magma_ofb_crypt(kuz_k, iv_cbc[:8], magma_ofb_crypt(kuz_k, iv_cbc[:8], pt)) == pt
    assert magma_cfb_decrypt(kuz_k, iv_cbc[:8], magma_cfb_encrypt(kuz_k, iv_cbc[:8], pt)) == pt

    assert hmac_sha512_256(b"k", pt) == hmac.new(b"k", pt, lambda d=b"": hashlib.new("sha512_256", d)).digest()
    assert len(hkdf_sha512_256(b"ikm", salt=b"s", info=b"i", length=32)) == 32
    assert pbkdf2_sha512_256(b"pw", b"salt", 64, 32) == hashlib.pbkdf2_hmac("sha512_256", b"pw", b"salt", 64, 32)


def test_phase51_52_batch32_1050papers_16pt_audit_zero_iso_and_exp19(tmp_path: Path) -> None:
    assert len(paper_repro_batch32.REPRODUCTIONS_BATCH32) == 30
    assert len(paper_repro_suite.REPRODUCTIONS) >= 1050

    for slug in (
        "chan2022committing-esorics",
        "harkins2008rfc5297-siv",
        "dworkin2010sp80038e-xts",
        "inoue2025xts-aead-tosc",
        "balon2025mid-psquare-tches",
        "wu2025randfree-mask-tches",
        "jha2024tnt-lrw-ec",
        "daemen2023shake-commit",
        "adomnicai2021fixslicing-tches",
        "richter2021fiver-tches",
    ):
        r = paper_repro_suite.run_reproduction(slug)
        assert r["verified"] is True, slug

    # 16-point Deep Forensic KB Audit passes 16/16 with 0 issues & 0 isolated Full Platform Graph nodes!
    db_path = _build_temp_db(tmp_path)
    audit = kb_freshness_auditor.run_kb_freshness_audit(db_path=db_path)
    assert audit["all_verified"] is True, audit
    assert audit["checks_passed"] >= 16 and audit["checks_passed"] == audit["checks_total"]
    assert audit["total_issues"] == 0
    plat = audit["checks"]["platform_graph_and_method_card_integrity"]
    assert plat["passed"] is True and plat["full_graph_isolated"] == 0
    assert audit["checks"]["cipher_specs"]["total"] >= 350
    assert audit["checks"]["papers_metadata_and_dedup"]["total"] >= 1050
    assert audit["checks"]["standards_freshness"]["total"] >= 245
    assert audit["checks"]["attack_benchmarks"]["total"] >= 655
    assert audit["checks"]["code_templates"]["total"] >= 175

    # Benchmark Exp 19 receipt + HTML rendering
    bench_json = Path("data/platform_research_benchmarks.json")
    assert bench_json.exists()
    bundle = json.loads(bench_json.read_text(encoding="utf-8"))
    exp19 = bundle.get("experiment_19_wave15_committing_350ciphers_1050papers")
    assert exp19 is not None and exp19["all_verified"] is True
    assert exp19["kb_audit_16pt"]["papers"] >= 1050
    assert exp19["kb_audit_16pt"]["ciphers"] >= 350
    assert exp19["kb_audit_16pt"]["full_graph_isolated"] == 0

    app = create_app(db_path)
    client = app.test_client()
    bpage = client.get("/benchmarks-report")
    assert bpage.status_code == 200
    bhtml = bpage.get_data(as_text=True)
    assert any(marker in bhtml for marker in ("19 / 19", "20 / 20", "21 / 21"))
    assert "exp19" in bhtml
