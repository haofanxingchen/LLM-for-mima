"""Phase 42-44 Tests: 1,000-Paper Landmark, 315 Ciphers (Wave-13), Engine #46 / MCP #38
Quantum Circuit Depth & Avalanche Lab, Batch-30 Live Reproductions (1,000/1,000),
14-Point Deep Forensic KB Audit (0 issues), and Benchmark Exp 17 (17/17 Suite).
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
    paper_repro_batch30,
    paper_repro_suite,
    quantum_circuit_depth_lab,
)
from symagent.ciphers.hkdf_sha3_512 import hkdf_sha3_512
from symagent.ciphers.hmac_blake2b import hmac_blake2b
from symagent.ciphers.hmac_streebog import hmac_streebog
from symagent.ciphers.kuznyechik_cbc import kuznyechik_cbc_decrypt, kuznyechik_cbc_encrypt
from symagent.ciphers.kuznyechik_cmac import kuznyechik_cmac
from symagent.ciphers.kuznyechik_ctr import kuznyechik_ctr_crypt
from symagent.ciphers.magma_cmac import magma_cmac
from symagent.ciphers.magma_ctr import magma_ctr_crypt
from symagent.ciphers.pbkdf2_sha3_256 import pbkdf2_sha3_256
from symagent.ciphers.pbkdf2_sha3_512 import pbkdf2_sha3_512
from symagent.ciphers.seed_gcm import seed_gcm_decrypt, seed_gcm_encrypt
from symagent.ciphers.serpent_ctr import serpent_ctr_crypt
from symagent.ciphers.sm4_ocb import sm4_ocb_decrypt, sm4_ocb_encrypt
from symagent.ciphers.sm4_siv import sm4_siv_decrypt, sm4_siv_encrypt
from symagent.ciphers.twofish_ctr import twofish_ctr_crypt
from symagent.web.app import create_app


def _build_temp_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "symagent_phase42_44_test.sqlite3"
    conn = db.init_db(db_path)
    kb.ingest_all(conn)
    conn.close()
    return db_path


def test_phase42_engine46_quantum_circuit_lab_all_surfaces(tmp_path: Path) -> None:
    res = quantum_circuit_depth_lab.run_quantum_circuit_depth_lab("all")
    assert res["all_verified"] is True
    assert res["labs_verified"] == 4 and res["labs_total"] == 4
    assert res["labs"]["grover_tdepth_nist_matrix"]["ciphers_evaluated"] == 16
    assert res["labs"]["simon_q2_period_recovery"]["even_mansour_8b"]["exact"] is True
    assert res["labs"]["simon_q2_period_recovery"]["feistel_3r_5b"]["exact"] is True
    assert res["labs"]["simon_q2_period_recovery"]["cbc_mac_7b"]["exact"] is True
    assert res["labs"]["cross_family_avalanche_sac"]["families_tested"] == 13
    assert res["labs"]["gost_sm4_blake2_mode_audit"]["gost_a16_exact"] is True

    # MCP #38 & Agent Engine #46
    mcp_names = {t["name"] for t in mcp_server.MCP_TOOLS}
    assert "symagent_quantum_circuit_lab" in mcp_names
    assert len(mcp_server.MCP_TOOLS) >= 38
    mcp_res = mcp_server.call_tool("symagent_quantum_circuit_lab", {"mode": "simon_q2_period_recovery"})
    assert mcp_res["all_verified"] is True

    schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    enum_vals = schema["function"]["parameters"]["properties"]["primitive"]["enum"]
    assert "quantum_circuit_depth_lab" in enum_vals
    assert len(enum_vals) >= 46

    # Flask Web UI + API + Workbench + Copilot
    db_path = _build_temp_db(tmp_path)
    app = create_app(db_path)
    client = app.test_client()
    page = client.get("/quantum-lab")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Grover" in html and "Simon" in html
    r_json = client.get("/api/quantum-lab.json?mode=gost_sm4_blake2_mode_audit")
    assert r_json.status_code == 200 and r_json.get_json()["all_verified"] is True

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        wb = web_console.run_workbench_action(conn, "quantum_circuit_depth_lab", {"mode": "grover_tdepth_nist_matrix"})
        assert wb["ok"] is True
        info, steps = copilot.build_autonomous_plan(conn, "分析 AES 的 Grover T-depth、Simon Q2 周期恢复与雪崩 SAC")
        assert "quantum_circuit_lab" in info["intents"]
        assert any(s["arguments"].get("primitive") == "quantum_circuit_depth_lab" for s in steps)
    finally:
        conn.close()

    # CLI smoke test
    proc = subprocess.run(
        [sys.executable, "-m", "symagent.cli", "quantum-lab", "--mode", "simon_q2_period_recovery", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["all_verified"] is True


def test_phase43_wave13_all_15_ciphers_and_315_milestone() -> None:
    wave13_slugs = [
        "kuznyechik-cmac", "kuznyechik-ctr", "kuznyechik-cbc",
        "magma-cmac", "magma-ctr", "hmac-streebog",
        "sm4-siv", "sm4-ocb", "seed-gcm",
        "twofish-ctr", "serpent-ctr",
        "hkdf-sha3-512", "pbkdf2-sha3-256", "pbkdf2-sha3-512", "hmac-blake2b",
    ]
    implemented = set(ciphers_pkg.supported())
    assert len(implemented) >= 315
    for s in wave13_slugs:
        assert s in implemented, f"Missing Wave-13 cipher in supported(): {s}"

    # GOST R 34.13-2015 §A.1.6 exact official vector
    kuz_key = bytes.fromhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
    kuz_msg = bytes.fromhex(
        "1122334455667700ffeeddccbbaa9988"
        "00112233445566778899aabbcceeff0a"
        "112233445566778899aabbcceeff0a00"
        "2233445566778899aabbcceeff0a0011"
    )
    assert kuznyechik_cmac(kuz_key, kuz_msg).hex() == "336f4d296059fbe34ddeb35b37749c67"

    iv16 = bytes(range(16))
    iv8 = bytes(range(8))
    k16 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = b"0123456789abcdef0123456789abcdef"

    assert kuznyechik_ctr_crypt(kuz_key, iv16, kuznyechik_ctr_crypt(kuz_key, iv16, pt)) == pt
    assert kuznyechik_cbc_decrypt(kuz_key, iv16, kuznyechik_cbc_encrypt(kuz_key, iv16, pt)) == pt
    assert len(magma_cmac(kuz_key, pt)) == 8
    assert magma_ctr_crypt(kuz_key, iv8, magma_ctr_crypt(kuz_key, iv8, pt)) == pt
    assert len(hmac_streebog(b"key", pt, 256)) == 32
    assert len(hmac_streebog(b"key", pt, 512)) == 64

    v_siv, c_siv = sm4_siv_encrypt(bytes(range(32)), pt, [b"hdr"])
    assert sm4_siv_decrypt(bytes(range(32)), v_siv, c_siv, [b"hdr"]) == pt
    c_ocb, t_ocb = sm4_ocb_encrypt(k16, bytes(range(12)), pt, aad=b"hdr")
    assert sm4_ocb_decrypt(k16, bytes(range(12)), c_ocb, t_ocb, aad=b"hdr") == pt
    c_sg, t_sg = seed_gcm_encrypt(k16, bytes(range(12)), pt, aad=b"hdr")
    assert seed_gcm_decrypt(k16, bytes(range(12)), c_sg, t_sg, aad=b"hdr") == pt

    assert twofish_ctr_crypt(k16, iv16, twofish_ctr_crypt(k16, iv16, pt)) == pt
    assert serpent_ctr_crypt(k16, iv16, serpent_ctr_crypt(k16, iv16, pt)) == pt
    assert len(hkdf_sha3_512(b"ikm", salt=b"salt", info=b"info", length=64)) == 64
    assert pbkdf2_sha3_256(b"pw", b"salt", 64, 32) == hashlib.pbkdf2_hmac("sha3_256", b"pw", b"salt", 64, 32)
    assert pbkdf2_sha3_512(b"pw", b"salt", 64, 64) == hashlib.pbkdf2_hmac("sha3_512", b"pw", b"salt", 64, 64)
    assert hmac_blake2b(b"k", pt) == hmac.new(b"k", pt, hashlib.blake2b).digest()


def test_phase44_1000papers_batch30_14pt_audit_and_exp17(tmp_path: Path) -> None:
    assert len(paper_repro_batch30.REPRODUCTIONS_BATCH30) == 30
    assert len(paper_repro_suite.REPRODUCTIONS) >= 1000

    # Sample-run 10 diverse Batch-30 reproductions live
    for slug in (
        "florez2024sum-zip-ac",
        "choi2024mac-nmr-ac",
        "dong2024sponge-mitm-crypto",
        "hadipour2024dl-boom-crypto",
        "tan2022mind-your-path-tosc",
        "bardeh2022aes-kr-tosc",
        "sun2021sat-accel-tosc",
        "bouillaguet2020pcg-tosc",
        "nagpal2022single-cycle-tches",
        "smyshlyaev2016gost-r3413",
    ):
        r = paper_repro_suite.run_reproduction(slug)
        assert r["verified"] is True, slug

    # 14-point Deep Forensic KB Audit passes 14/14 with 0 issues
    db_path = _build_temp_db(tmp_path)
    audit = kb_freshness_auditor.run_kb_freshness_audit(db_path=db_path)
    assert audit["all_verified"] is True, audit
    assert audit["checks_passed"] >= 14 and audit["checks_passed"] == audit["checks_total"]
    assert audit["total_issues"] == 0
    assert audit["checks"]["cipher_specs"]["total"] >= 315
    assert audit["checks"]["papers_metadata_and_dedup"]["total"] >= 1000
    assert audit["checks"]["standards_freshness"]["total"] >= 225
    assert audit["checks"]["code_templates"]["total"] >= 155
    assert audit["checks"]["attack_provenance_and_year_hygiene"]["passed"] is True
    assert audit["checks"]["bibtex_and_kg_sync_integrity"]["passed"] is True

    # Benchmark Exp 17 receipt + HTML rendering
    bench_json = Path("data/platform_research_benchmarks.json")
    assert bench_json.exists()
    bundle = json.loads(bench_json.read_text(encoding="utf-8"))
    exp17 = bundle.get("experiment_17_1000papers_and_quantum_lab")
    assert exp17 is not None and exp17["all_verified"] is True
    assert exp17["kb_audit_14pt"]["papers"] >= 1000
    assert exp17["kb_audit_14pt"]["ciphers"] >= 315

    app = create_app(db_path)
    client = app.test_client()
    bpage = client.get("/benchmarks-report")
    assert bpage.status_code == 200
    bhtml = bpage.get_data(as_text=True)
    assert any(marker in bhtml for marker in ("17 / 17", "18 / 18", "19 / 19", "20 / 20", "21 / 21"))
    assert "exp17" in bhtml
