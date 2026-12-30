"""Phase 45-48 Tests: Wave-14 330 Ciphers, 1,020 Strictly Unique Zero-Near-Dup Papers,
Engine #47 / MCP #39 Hardware Masking & Fault Countermeasure Lab (/masking-lab),
Batch-31 Live Reproductions + 13 ePrint->Journal Alias Resolutions,
15-Point Deep Forensic KB Audit (Check 15 semantic_eprint_journal_dedup, 0 issues),
and Benchmark Exp 18 (18/18 Suite).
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
    paper_repro_batch31,
    paper_repro_suite,
    sidechannel_masking_fault_lab,
)
from symagent.ciphers.aes_256_cbc import aes_256_cbc_decrypt, aes_256_cbc_encrypt
from symagent.ciphers.aes_256_ctr import aes_256_ctr_crypt
from symagent.ciphers.aes_256_gcm import aes_256_gcm_decrypt, aes_256_gcm_encrypt
from symagent.ciphers.aria_ocb import aria_ocb_decrypt, aria_ocb_encrypt
from symagent.ciphers.blowfish_ctr import blowfish_ctr_crypt
from symagent.ciphers.camellia_ocb import camellia_ocb_decrypt, camellia_ocb_encrypt
from symagent.ciphers.hkdf_blake2b import hkdf_blake2b
from symagent.ciphers.hkdf_blake2s import hkdf_blake2s
from symagent.ciphers.hmac_blake2s import hmac_blake2s
from symagent.ciphers.idea_cbc import idea_cbc_decrypt, idea_cbc_encrypt
from symagent.ciphers.kmac_xof128 import kmac_xof128
from symagent.ciphers.kmac_xof256 import kmac_xof256
from symagent.ciphers.pbkdf2_blake2b import pbkdf2_blake2b
from symagent.ciphers.pbkdf2_blake2s import pbkdf2_blake2s
from symagent.ciphers.sm4_eax import sm4_eax_decrypt, sm4_eax_encrypt
from symagent.web.app import create_app


def _build_temp_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "symagent_phase45_48_test.sqlite3"
    conn = db.init_db(db_path)
    kb.ingest_all(conn)
    conn.close()
    return db_path


def test_phase46_engine47_masking_fault_lab_all_surfaces(tmp_path: Path) -> None:
    res = sidechannel_masking_fault_lab.run_sidechannel_masking_fault_lab("all")
    assert res["all_verified"] is True
    assert res["labs_verified"] == 4 and res["labs_total"] == 4
    l1 = res["labs"]["boolean_isw_dom_probing_prover"]
    assert l1["dom1_single_probe_uniform"] is True
    assert l1["dom1_unregistered_glitch_leak_detected"] is True
    assert l1["isw2_3share_states_exhausted"] == 512
    assert l1["isw2_two_probe_uniform"] is True
    l2 = res["labs"]["sbox_multiplicative_complexity_matrix"]
    assert l2["ciphers_evaluated"] == 16 and l2["chi_sbox_and_depth"] == 1
    l3 = res["labs"]["fault_countermeasure_dfa_vs_sifa"]
    assert l3["aes_dual_rail_dfa_blocked"] == 100
    assert l3["sm4_dual_rail_dfa_blocked"] == 100
    assert l3["naive_duplication_bypassed_by_sifa"] is True
    l4 = res["labs"]["wave14_finalist_pq256_parity"]
    assert l4["verified"] is True

    # MCP #39 & Agent Engine #47
    mcp_names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_masking_fault_lab" in mcp_names
    assert len(mcp_server.MCP_TOOLS) >= 39
    mcp_res = mcp_server.call_tool("symagent_masking_fault_lab", {"mode": "boolean_isw_dom_probing_prover"})
    assert mcp_res["all_verified"] is True

    schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    enum_vals = schema["function"]["parameters"]["properties"]["primitive"]["enum"]
    assert "sidechannel_masking_fault_lab" in enum_vals
    assert len(enum_vals) >= 47

    # Flask Web UI + API + Workbench + Copilot
    db_path = _build_temp_db(tmp_path)
    app = create_app(db_path)
    client = app.test_client()
    page = client.get("/masking-lab")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "ISW" in html and "SIFA" in html
    r_json = client.get("/api/masking-lab.json?mode=fault_countermeasure_dfa_vs_sifa")
    assert r_json.status_code == 200 and r_json.get_json()["all_verified"] is True

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        wb = web_console.run_workbench_action(conn, "sidechannel_masking_fault_lab", {"mode": "sbox_multiplicative_complexity_matrix"})
        assert wb["ok"] is True
        info, steps = copilot.build_autonomous_plan(conn, "验证 AES 与 Ascon 的布尔掩码 DOM/ISW 探针安全与 DFA vs SIFA 故障对策")
        assert "masking_fault_lab" in info["intents"]
        assert any(s["arguments"].get("primitive") == "sidechannel_masking_fault_lab" for s in steps)
    finally:
        conn.close()

    # CLI smoke test
    proc = subprocess.run(
        [sys.executable, "-m", "symagent.cli", "masking-lab", "--mode", "boolean_isw_dom_probing_prover", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["all_verified"] is True


def test_phase45_wave14_all_15_ciphers_and_330_milestone() -> None:
    wave14_slugs = [
        "aes-256-gcm", "aes-256-cbc", "aes-256-ctr",
        "kmac-xof128", "kmac-xof256",
        "camellia-ocb", "aria-ocb", "sm4-eax",
        "idea-cbc", "blowfish-ctr",
        "hmac-blake2s", "hkdf-blake2b", "hkdf-blake2s",
        "pbkdf2-blake2b", "pbkdf2-blake2s",
    ]
    implemented = set(ciphers_pkg.supported())
    assert len(implemented) >= 330
    for s in wave14_slugs:
        assert s in implemented, f"Missing Wave-14 cipher in supported(): {s}"

    # NIST SP 800-38D AES-256-GCM TC14 & SP 800-38A §F.2.5/§F.5.5 exact vectors
    ct14, tag14 = aes_256_gcm_encrypt(bytes(32), bytes(12), bytes(16))
    assert ct14.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
    assert tag14.hex() == "d0d1c8a799996bf0265b98b5d48ab919"
    assert aes_256_gcm_decrypt(bytes(32), bytes(12), ct14, tag14) == bytes(16)

    k256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    iv_cbc = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    iv_ctr = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    c_cbc = aes_256_cbc_encrypt(k256, iv_cbc, pt)
    assert c_cbc.hex() == "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
    assert aes_256_cbc_decrypt(k256, iv_cbc, c_cbc) == pt
    assert aes_256_ctr_crypt(k256, iv_ctr, pt).hex() == "601ec313775789a5b7a7f504bbf3d228"

    k16 = bytes(range(16))
    n12 = bytes(range(12))
    n16 = bytes(range(16))
    iv8 = bytes(range(8))
    msg = b"Wave-14-330-Ciphers-Unit-Test!!!"

    assert kmac_xof128(k16, msg, 64)[:32] == kmac_xof128(k16, msg, 32)
    assert kmac_xof256(k16, msg, 96)[:64] == kmac_xof256(k16, msg, 64)

    c_co, t_co = camellia_ocb_encrypt(k16, n12, msg, aad=b"aad")
    assert camellia_ocb_decrypt(k16, n12, c_co, t_co, aad=b"aad") == msg
    c_ao, t_ao = aria_ocb_encrypt(k16, n12, msg, aad=b"aad")
    assert aria_ocb_decrypt(k16, n12, c_ao, t_ao, aad=b"aad") == msg
    c_se, t_se = sm4_eax_encrypt(k16, n16, msg, aad=b"aad")
    assert sm4_eax_decrypt(k16, n16, c_se, t_se, aad=b"aad") == msg

    assert idea_cbc_decrypt(k16, iv8, idea_cbc_encrypt(k16, iv8, msg)) == msg
    assert blowfish_ctr_crypt(k16, iv8, blowfish_ctr_crypt(k16, iv8, msg)) == msg
    assert hmac_blake2s(b"k", msg) == hmac.new(b"k", msg, hashlib.blake2s).digest()
    assert len(hkdf_blake2b(b"ikm", salt=b"s", info=b"i", length=64)) == 64
    assert len(hkdf_blake2s(b"ikm", salt=b"s", info=b"i", length=32)) == 32
    assert pbkdf2_blake2b(b"pw", b"salt", 64, 64) == hashlib.pbkdf2_hmac("blake2b", b"pw", b"salt", 64, 64)
    assert pbkdf2_blake2s(b"pw", b"salt", 64, 32) == hashlib.pbkdf2_hmac("blake2s", b"pw", b"salt", 64, 32)


def test_phase47_48_batch31_dedup_aliases_15pt_audit_and_exp18(tmp_path: Path) -> None:
    assert len(paper_repro_batch31.REPRODUCTIONS_BATCH31) == 33
    assert len(paper_repro_suite.REPRODUCTIONS) >= 1020

    # Sample-run 10 diverse Batch-31 reproductions live
    for slug in (
        "shahmirzadi2023cubic-mask-tches",
        "dobraunig2019suffix-sponge-tosc",
        "ito2025pi-dlsca-tches",
        "cassiers2024ascon-gadgets-tches",
        "berti2023parallel-gadgets-tches",
        "kelsey2024xdrbg-tosc",
        "grassi2023bsq-tosc",
        "may2022quantum-period-tosc",
        "boeuf2023monomial-subspace-tosc",
        "erata2024quantum-sca-tches",
    ):
        r = paper_repro_suite.run_reproduction(slug)
        assert r["verified"] is True, slug

    # Verify consolidated historical ePrint -> Journal aliases still resolve transparently
    for old_alias in (
        "eprint-2012-351-siphash",
        "eprint-2024-604",
        "eprint-2023-1701",
        "eprint-2024-255",
        "eprint-2025-1542-ascon-sat-partition",
    ):
        r = paper_repro_suite.run_reproduction(old_alias)
        assert r["verified"] is True, old_alias

    # 15-point Deep Forensic KB Audit passes 15/15 with 0 issues (incl. Check 15 semantic_eprint_journal_dedup)
    db_path = _build_temp_db(tmp_path)
    audit = kb_freshness_auditor.run_kb_freshness_audit(db_path=db_path)
    assert audit["all_verified"] is True, audit
    assert audit["checks_passed"] >= 15 and audit["checks_passed"] == audit["checks_total"]
    assert audit["total_issues"] == 0
    assert audit["checks"]["semantic_eprint_journal_dedup"]["passed"] is True
    assert audit["checks"]["cipher_specs"]["total"] >= 330
    assert audit["checks"]["papers_metadata_and_dedup"]["total"] >= 1020
    assert audit["checks"]["standards_freshness"]["total"] >= 235
    assert audit["checks"]["attack_benchmarks"]["total"] >= 635
    assert audit["checks"]["code_templates"]["total"] >= 165

    # Benchmark Exp 18 receipt + HTML rendering
    bench_json = Path("data/platform_research_benchmarks.json")
    assert bench_json.exists()
    bundle = json.loads(bench_json.read_text(encoding="utf-8"))
    exp18 = bundle.get("experiment_18_wave14_masking_1020papers")
    assert exp18 is not None and exp18["all_verified"] is True
    assert exp18["kb_audit_15pt"]["papers"] >= 1020
    assert exp18["kb_audit_15pt"]["ciphers"] >= 330
    assert exp18["kb_audit_15pt"]["semantic_dedup_passed"] is True

    app = create_app(db_path)
    client = app.test_client()
    bpage = client.get("/benchmarks-report")
    assert bpage.status_code == 200
    bhtml = bpage.get_data(as_text=True)
    assert any(marker in bhtml for marker in ("18 / 18", "19 / 19", "20 / 20", "21 / 21"))
    assert "exp18" in bhtml
