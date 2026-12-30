"""Phase 33–35 Tests: KB Forensic Repairs, 8-Point KB Freshness Auditor & Wave-10 15 Ciphers / 880 Papers."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import yaml

from symagent import ciphers as ciphers_pkg, copilot, db, kb, mcp_server, web_console
from symagent.agent import tools as agent_tools
from symagent.analysis import kb_freshness_auditor, paper_repro_batch27, paper_repro_suite
from symagent.ciphers.aegis_128 import aegis128_open, aegis128_seal
from symagent.ciphers.aes_ff1 import ff1_decrypt_str, ff1_encrypt_str
from symagent.ciphers.aria_cbc import aria_cbc_decrypt, aria_cbc_encrypt
from symagent.ciphers.aria_ctr import aria_ctr_crypt
from symagent.ciphers.ascon_cxof128 import ascon_cxof128_sp800_232
from symagent.ciphers.camellia_cbc import camellia_cbc_decrypt, camellia_cbc_encrypt
from symagent.ciphers.camellia_ctr import camellia_ctr_crypt
from symagent.ciphers.chaskey import chaskey_mac as chaskey12_mac
from symagent.ciphers.chaskey_8 import chaskey_mac as chaskey8_mac
from symagent.ciphers.hchacha20 import hchacha20
from symagent.ciphers.hmac_ripemd160 import hmac_ripemd160
from symagent.ciphers.hsalsa20 import hsalsa20
from symagent.ciphers.kbkdf_ctr import kbkdf_counter_hmac_sha256
from symagent.ciphers.kbkdf_dpi import kbkdf_double_pipeline_hmac_sha256
from symagent.ciphers.kbkdf_fb import kbkdf_feedback_hmac_sha256
from symagent.ciphers.seed_cbc import seed_cbc_decrypt, seed_cbc_encrypt
from symagent.ciphers.sha3_224 import Sha3_224Hash
from symagent.config import KB_DIR
from symagent.web.app import create_app


def _build_temp_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "symagent_phase34_test.sqlite3"
    conn = db.init_db(db_path)
    kb.ingest_all(conn)
    conn.close()
    return db_path


def test_kb_freshness_auditor_all_8_checks_pass(tmp_path: Path) -> None:
    db_path = _build_temp_db(tmp_path)
    res = kb_freshness_auditor.run_kb_freshness_audit(db_path=db_path)
    assert res["all_verified"] is True, res
    assert res["checks_passed"] == res["checks_total"]
    assert res["checks_total"] >= 12
    assert res["total_issues"] == 0
    assert res["checks"]["cipher_specs"]["total"] >= 265
    assert res["checks"]["standards_freshness"]["total"] >= 195
    assert res["checks"]["papers_metadata_and_dedup"]["total"] >= 880
    assert res["checks"]["paper_repro_alignment"]["total"] == len(paper_repro_suite.REPRODUCTIONS)
    assert res["checks"]["attack_benchmarks"]["total"] >= 550
    assert res["checks"]["code_templates"]["total"] >= 125
    assert res["checks"]["frontier_recency"]["total"] >= 240


def test_phase33_forensic_repairs_regression() -> None:
    # 1. CHAM attribution fixed to ICISC 2017 / Revised ICISC 2019
    cham = yaml.safe_load((KB_DIR / "ciphers" / "cham.yaml").read_text(encoding="utf-8"))
    assert "WISA 2014" not in str(cham)
    assert "ICISC 2017" in str(cham)

    # 2. Grain-128AEAD internal contradiction resolved (320 init clocks == 320 rounds)
    grain = yaml.safe_load((KB_DIR / "ciphers" / "grain128aead.yaml").read_text(encoding="utf-8"))
    assert int(grain["cipher"]["rounds"]) == 320
    assert int(grain["cipher"]["spec"]["init_clocks"]) == 320

    # 3. NIST SP 800-38G Rev.1 removed FF3/FF3-1 from approved algorithms
    stds = yaml.safe_load((KB_DIR / "standards" / "standards.yaml").read_text(encoding="utf-8"))["standards"]
    fpe_stds = [s for s in stds if "800-38g" in s["slug"].lower()]
    assert fpe_stds
    for s in fpe_stds:
        algs = [a.upper() for a in s.get("algorithms", [])]
        assert "FF3" not in algs and "FF3-1" not in algs

    # 4. Kelsey-Schneier second-preimage memory_log2 fixed (<= time_log2)
    collected = yaml.safe_load((KB_DIR / "benchmarks" / "collected.yaml").read_text(encoding="utf-8"))["attacks"]
    for a in collected:
        if a.get("attack_type") == "second-preimage" and a.get("cipher_slug") in ("md5", "sha1", "sha256", "sha512"):
            assert float(a["memory_log2"]) <= float(a["time_log2"])


def test_wave10_all_15_ciphers_live_vectors() -> None:
    # 1. NIST SP 800-232 Ascon-CXOF128
    cx0 = ascon_cxof128_sp800_232(b"abc", b"", 32)
    cx1 = ascon_cxof128_sp800_232(b"abc", b"domain-1", 32)
    assert len(cx0) == 32 and cx0 != cx1

    # 2. NIST SP 800-38G Rev.1 AES-128-FF1 official Samples 1 & 2
    k = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    assert ff1_encrypt_str(k, b"", "0123456789", radix=10) == "2433477484"
    assert ff1_decrypt_str(k, b"", "2433477484", radix=10) == "0123456789"
    assert ff1_encrypt_str(k, bytes.fromhex("39383736353433323130"), "0123456789", radix=10) == "6124200773"

    # 3. AEGIS-128 5-state AEAD
    ct, tag = aegis128_seal(bytes(16), bytes(16), b"hello aegis-128", aad=b"header")
    assert aegis128_open(bytes(16), bytes(16), ct, tag, aad=b"header") == b"hello aegis-128"

    # 4-5. HChaCha20 §2.2.1 & HSalsa20
    sub = hchacha20(
        bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        bytes.fromhex("000000090000004a0000000031415927"),
    )
    assert sub.hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    assert len(hsalsa20(bytes(32), bytes(16))) == 32

    # 6-7. SP 800-108 KBKDF Counter vs Feedback vs Double-Pipeline
    k_ctr = kbkdf_counter_hmac_sha256(bytes(32), b"lbl", b"ctx", 32)
    k_fb = kbkdf_feedback_hmac_sha256(bytes(32), b"lbl", b"ctx", 32, iv=bytes(32))
    k_dpi = kbkdf_double_pipeline_hmac_sha256(bytes(32), b"lbl", b"ctx", 32)
    assert len({k_ctr, k_fb, k_dpi}) == 3

    # 8-9. FIPS 202 SHA3-224 & RFC 2286 HMAC-RIPEMD160
    assert Sha3_224Hash().digest(b"").hex() == "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7"
    assert hmac_ripemd160(bytes.fromhex("0b" * 20), b"Hi There").hex() == "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668"

    # 10-14. Camellia/ARIA CBC & CTR + RFC 4196 SEED-CBC
    iv = bytes(16)
    pt = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    assert camellia_cbc_decrypt(k, iv, camellia_cbc_encrypt(k, iv, pt)) == pt
    assert camellia_ctr_crypt(k, iv, camellia_ctr_crypt(k, iv, pt)) == pt
    assert aria_cbc_decrypt(k, iv, aria_cbc_encrypt(k, iv, pt)) == pt
    assert aria_ctr_crypt(k, iv, aria_ctr_crypt(k, iv, pt)) == pt
    seed_ct = seed_cbc_encrypt(bytes(16), iv, pt)
    assert seed_ct.hex() == "5ebac6e0054e166819aff1cc6d346cdb"
    assert seed_cbc_decrypt(bytes(16), iv, seed_ct) == pt

    # 15. Chaskey-8 vs Chaskey-12
    assert chaskey8_mac(k, pt, rounds=8, tag_bytes=16) != chaskey12_mac(k, pt, rounds=12, tag_bytes=16)

    # All 15 registered in ciphers registry
    supported = set(ciphers_pkg.supported())
    for slug in (
        "ascon-cxof128", "aes-ff1", "aegis-128", "hchacha20", "hsalsa20",
        "kbkdf-fb", "kbkdf-dpi", "sha3-224", "hmac-ripemd160",
        "camellia-cbc", "camellia-ctr", "aria-cbc", "aria-ctr", "seed-cbc", "chaskey-8",
    ):
        assert slug in supported


def test_batch27_reproductions_and_surfaces(tmp_path: Path) -> None:
    # Run representative live Batch-27 reproductions
    assert len(paper_repro_batch27.REPRODUCTIONS_BATCH27) == 38
    assert len(paper_repro_suite.REPRODUCTIONS) >= 880
    for slug in ("porechna2026sha256-39step", "liu2025aegis-multidim-tosc", "dworkin2025sp80038gr1-ff1", "lee2005rfc4196-seed-cbc"):
        res = paper_repro_suite.run_reproduction(slug)
        assert res["verified"] is True

    # MCP #34 registered & live call
    mcp_names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_kb_freshness_audit" in mcp_names
    assert len(mcp_server.MCP_TOOLS) >= 34
    mcp_res = mcp_server.call_tool("symagent_kb_freshness_audit", {})
    assert mcp_res["all_verified"] is True and mcp_res["checks_passed"] >= 12

    # Agent Engine #42 enum & Workbench & Copilot & Web endpoints
    schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    assert "kb_freshness_audit" in schema["function"]["parameters"]["properties"]["primitive"]["enum"]

    db_path = _build_temp_db(tmp_path)
    app = create_app(db_path)
    client = app.test_client()
    r_json = client.get("/api/kb-freshness.json")
    assert r_json.status_code == 200
    payload = r_json.get_json()
    assert payload["all_verified"] is True and payload["checks_passed"] >= 12

    r_html = client.get("/db-audit")
    assert r_html.status_code == 200
    assert "真实性与时效性" in r_html.get_data(as_text=True)

    r_bench = client.get("/benchmarks-report")
    assert r_bench.status_code == 200
    assert any(marker in r_bench.get_data(as_text=True) for marker in ("14 / 14", "15 / 15", "16 / 16", "17 / 17", "18 / 18", "19 / 19", "20 / 20", "21 / 21"))

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        wb = web_console.run_workbench_action(conn, "kb_freshness_audit", {})
        assert wb["ok"] is True
        info, steps = copilot.build_autonomous_plan(conn, "核查知识库有没有错误或过期标准")
        assert "kb_freshness_audit" in info["intents"]
        assert any(s["arguments"].get("primitive") == "kb_freshness_audit" for s in steps)
    finally:
        conn.close()

    # CLI kb-audit --json
    proc = subprocess.run(
        [sys.executable, "-m", "symagent", "kb-audit", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    cli_data = json.loads(proc.stdout)
    assert cli_data["all_verified"] is True and cli_data["checks_passed"] >= 12
