"""Wave-53 tests: Machine-Callable KB Action Index, Alias Resolver & Migration Advisor."""

from __future__ import annotations

import pytest

from symagent import db, kb, kb_dispatch
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def conn():
    c = db.init_db()
    kb_dispatch.ensure_action_index(c)
    yield c
    c.close()


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as cl:
        yield cl


def test_action_index_covers_all_380_ciphers_and_exact_solvers(conn):
    n_ciphers = int(conn.execute("SELECT COUNT(*) FROM ciphers").fetchone()[0])
    n_index = kb_dispatch.rebuild_cipher_action_index(conn)
    assert n_ciphers >= 380
    assert n_index == n_ciphers

    summary = {s["id"]: s["count"] for s in kb_dispatch.summarize_solver_counts(conn)}
    assert summary["kat_verify"] == n_ciphers
    assert summary["playground_avalanche"] == n_ciphers
    assert summary["dossier"] == n_ciphers
    assert summary["spn_cpsat"] == 24
    assert summary["spn_sandwich_bct_dlct"] == 24
    assert summary["key_recovery_stitcher"] == 36
    assert summary["sbox_8bit_fwht"] >= 20
    assert summary["cipher_dag"] >= 50
    assert summary["tweakey_cpsat"] >= 11
    assert summary["impossible_zc"] >= 15
    assert summary["quantum_maxdepth"] >= 20


@pytest.mark.parametrize(
    ("raw", "expected_slug"),
    [
        ("国密SM4", "sm4"),
        ("GB/T 32907", "sm4"),
        ("祖冲之", "zuc"),
        ("3GPP EEA3", "zuc"),
        ("FIPS 197", "aes"),
        ("Rijndael", "aes"),
        ("SP 800-232", "ascon-aead128"),
        ("Triple-DES", "3des"),
        ("ARC4", "rc4"),
        ("SKINNY-128-128", "skinny"),
        ("Deoxys", "deoxys-bc"),
        ("Keccak", "sha3"),
    ],
)
def test_alias_resolver_maps_chinese_and_standards(conn, raw, expected_slug):
    res = kb_dispatch.resolve_cipher_slug(conn, raw)
    assert res["ok"] is True
    assert res["slug"] == expected_slug
    assert res["confidence"] >= 0.90


def test_alias_resolver_typo_returns_candidates(conn):
    res = kb_dispatch.resolve_cipher_slug(conn, "presnt")
    assert res["ok"] is False
    slugs = [c["slug"] for c in res["candidates"]]
    assert "present" in slugs


def test_cipher_manifest_includes_solvers_actions_and_migration(conn):
    m_skinny = kb_dispatch.get_cipher_manifest(conn, "SKINNY-128-128")
    assert m_skinny["ok"] is True
    assert m_skinny["cipher"]["slug"] == "skinny"
    assert m_skinny["solver_count"] >= 10
    for req in ("spn_cpsat", "tweakey_cpsat", "impossible_zc", "key_recovery_stitcher", "sbox_8bit_fwht"):
        assert req in m_skinny["solver_ids"]
    assert m_skinny["migration"] is None

    m_des = kb_dispatch.get_cipher_manifest(conn, "Triple-DES")
    assert m_des["ok"] is True
    assert m_des["cipher"]["slug"] == "3des"
    assert m_des["cipher"]["lifecycle_status"] == "deprecated"
    assert m_des["migration"] is not None
    assert m_des["migration"]["needs_migration"] is True
    assert m_des["migration"]["urgency"] == "critical"
    rec_slugs = [r["slug"] for r in m_des["migration"]["recommendations"]]
    assert "aes" in rec_slugs or "aes-256-gcm" in rec_slugs
    assert "/compare?c=3des" in m_des["migration"]["compare_url"]


def test_smart_select_ciphers_multi_filters(conn):
    hot_spn = kb_dispatch.smart_select_ciphers(conn, status="hot", solver="spn_cpsat", limit=50)
    assert hot_spn["ok"] is True
    assert hot_spn["total_matched"] >= 5
    for item in hot_spn["items"]:
        assert item["lifecycle_status"] == "hot"
        assert "spn_cpsat" in item["solvers"]

    pq_common = kb_dispatch.smart_select_ciphers(conn, status="common", pq_ready=True, min_key_bits=256, limit=50)
    assert pq_common["ok"] is True
    assert pq_common["total_matched"] >= 15
    for item in pq_common["items"]:
        assert item["pq_ready"] is True
        assert (item["key_bits_max"] or 0) >= 256


def test_wave53_web_apis_and_alias_redirect(client):
    r_resolve = client.get("/api/kb/resolve?q=国密SM4")
    assert r_resolve.status_code == 200
    assert r_resolve.get_json()["slug"] == "sm4"

    r_manifest = client.get("/api/kb/cipher/Rijndael/manifest")
    assert r_manifest.status_code == 200
    m = r_manifest.get_json()
    assert m["cipher"]["slug"] == "aes"
    assert "sbox_8bit_fwht" in m["solver_ids"]

    r_mig = client.get("/api/kb/migration/md5")
    assert r_mig.status_code == 200
    mig = r_mig.get_json()
    assert mig["needs_migration"] is True
    assert any(x["slug"] in ("sha256", "sha3", "blake3", "sm3") for x in mig["recommendations"])

    r_pick = client.get("/api/kb/pick?status=deprecated&limit=50")
    assert r_pick.status_code == 200
    pk = r_pick.get_json()
    assert pk["total_matched"] >= 40

    r_solvers = client.get("/api/kb/solvers")
    assert r_solvers.status_code == 200
    assert r_solvers.get_json()["count"] == 12

    # Alias redirect on /ciphers/<alias>
    r_redir = client.get("/ciphers/Rijndael", follow_redirects=False)
    assert r_redir.status_code == 302
    assert r_redir.headers["Location"].endswith("/ciphers/aes")
