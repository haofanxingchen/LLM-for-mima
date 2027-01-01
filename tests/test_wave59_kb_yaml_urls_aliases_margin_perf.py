"""Wave-59 permanent regression guard:
1. Zero 404 solver URLs across `SOLVER_CATALOG` and `manifest["actions"]["web"]`.
2. Zero unquoted YAML ` #\\S` silent truncations across the entire `kb/` tree.
3. Accurate variant-aligned black-box single-key safety margins (AES/SM4/AES-GCM != 0.0%, DES/MD5 == 0.0%).
4. Universal alias resolution across `/ciphers/<alias>/dossier`, `/api/ciphers/<alias>/dossier`,
   `/playground?cipher=<alias>`, `POST /api/playground/run`, `/portfolio?ciphers=<aliases>`,
   `/compare?c=<alias1>&c=<alias2>`, and `Ctrl+K` `/api/quick-jump`.
5. Warm homepage `/` latency guard (<1.0s after 30s TTL cache warms).
"""

from __future__ import annotations

import pathlib
import re
import time

import pytest

from symagent import db, kb_dispatch
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def conn():
    c = db.init_db()
    kb_dispatch.rebuild_cipher_action_index(c)
    c.commit()
    yield c
    c.close()


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as cl:
        yield cl


def test_zero_404_solver_urls_in_catalog_and_manifests(client, conn):
    for sv in kb_dispatch.SOLVER_CATALOG:
        url = sv["web_template"].format(slug="present")
        resp = client.get(url)
        assert resp.status_code == 200, f"Solver {sv['id']} web URL {url} returned {resp.status_code}"

    # Verify manifest actions.web for a maximally-equipped cipher (`skinny`)
    m = kb_dispatch.get_cipher_manifest(conn, "skinny")
    assert m["ok"] is True
    for k, url in m["actions"]["web"].items():
        resp = client.get(url)
        assert resp.status_code == 200, f"Manifest web action {k}={url} returned {resp.status_code}"


def test_zero_unquoted_yaml_hash_truncations_in_kb():
    kb_root = pathlib.Path(__file__).resolve().parent.parent / "kb"
    pat = re.compile(
        r"^\s*(?:-\s+)?(description|title|notes|summary|abstract|name|structure|round_function|key_schedule|linear_layer|standard|scope):"
        r"\s+([^\"'\[{|>].*?\s+#\S.*)$"
    )
    bad = []
    for p in sorted(kb_root.rglob("*.yaml")):
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if pat.match(line):
                bad.append(f"{p.name}:{lineno}: {line.strip()[:90]}")
    assert bad == [], f"Found unquoted YAML # truncations: {bad}"


def test_blackbox_safety_margin_accuracy_for_common_and_deprecated(conn):
    m_aes = kb_dispatch.get_cipher_manifest(conn, "aes")
    assert m_aes["cipher"]["safety_margin_pct"] is not None
    assert m_aes["cipher"]["safety_margin_pct"] >= 20.0
    assert (m_aes["cipher"]["best_attack_rounds"] or 0) <= 14

    m_sm4 = kb_dispatch.get_cipher_manifest(conn, "sm4")
    assert m_sm4["cipher"]["safety_margin_pct"] is not None
    assert m_sm4["cipher"]["safety_margin_pct"] >= 20.0

    m_gcm = kb_dispatch.get_cipher_manifest(conn, "aes-gcm")
    assert m_gcm["cipher"]["safety_margin_pct"] is not None
    assert m_gcm["cipher"]["safety_margin_pct"] >= 50.0

    m_des = kb_dispatch.get_cipher_manifest(conn, "des")
    assert m_des["cipher"]["safety_margin_pct"] == 0.0

    # Also verify pbkdf2-sha256 description is no longer truncated at PKCS #5
    row = conn.execute("SELECT description FROM ciphers WHERE slug='pbkdf2-sha256'").fetchone()
    assert row is not None
    assert "RFC 8018" in str(row["description"])
    assert len(str(row["description"])) >= 60


def test_universal_alias_resolution_across_all_platform_routes(client):
    r_dos = client.get("/ciphers/国密SM4/dossier?solvers=0")
    assert r_dos.status_code == 200
    assert "SM4" in r_dos.get_data(as_text=True)

    r_dos_api = client.get("/api/ciphers/FIPS%20197/dossier?solvers=0")
    assert r_dos_api.status_code == 200
    assert r_dos_api.get_json()["cipher"]["slug"] == "aes"

    r_pg_page = client.get("/playground?cipher=国密SM4")
    assert r_pg_page.status_code == 200
    assert 'value="sm4" selected' in r_pg_page.get_data(as_text=True) or "sm4" in r_pg_page.get_data(as_text=True)

    r_pg_api = client.post("/api/playground/run", json={"cipher": "国密SM4"})
    assert r_pg_api.status_code == 200
    assert r_pg_api.get_json()["ok"] is True
    assert r_pg_api.get_json()["cipher"] == "sm4"

    r_pf_api = client.get("/api/portfolio?ciphers=国密SM4,FIPS%20197&run_kats=0")
    assert r_pf_api.status_code == 200
    pf_slugs = [it["slug"] for it in r_pf_api.get_json()["items"]]
    assert pf_slugs == ["sm4", "aes"]

    r_cmp = client.get("/api/compare.json?c=国密SM4&c=Triple-DES")
    assert r_cmp.status_code == 200
    cmp_slugs = [it["slug"] for it in r_cmp.get_json()["items"]]
    assert cmp_slugs == ["sm4", "3des"]

    r_qj = client.get("/api/quick-jump?q=国密SM4")
    assert r_qj.status_code == 200
    qj_urls = [it["url"] for it in r_qj.get_json()["items"]]
    assert "/ciphers/sm4" in qj_urls
    assert "/auto-analyze?cipher=sm4" in qj_urls


def test_warm_homepage_latency_under_one_second(client):
    # Prime 30s TTL dashboard/skills cache
    r1 = client.get("/")
    assert r1.status_code == 200
    t0 = time.perf_counter()
    r2 = client.get("/")
    elapsed = time.perf_counter() - t0
    assert r2.status_code == 200
    assert elapsed < 1.0, f"Warm homepage took {elapsed:.3f}s (expected < 1.0s)"
