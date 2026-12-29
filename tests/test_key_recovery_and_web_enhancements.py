"""Tests for expanded 24-cipher Key-Recovery Stitcher, Copilot SSE streaming, and Library PDF upload + distillation."""
from __future__ import annotations

import io
import json

from symagent import copilot, library
from symagent.analysis import key_recovery_stitcher as krs
from symagent.db import init_db
from symagent.web.app import create_app


def test_key_recovery_stitcher_24_ciphers_and_linear_dl_modes():
    assert len(krs.ALL_STITCH_CIPHERS) == 24
    for slug in ("aes", "sm4", "camellia", "aria", "speck", "simon", "lea", "cham", "lblock", "twine", "warp", "clefia"):
        res = krs.stitch_key_recovery(slug, r_in=1, r_out=1, empirical_trials=16)
        assert res["verified"] is True, f"{slug} envelope verification failed"
        assert res["empirical_envelope_check"]["verified"] is True
        assert res["complexity"]["valid_attack"] is True, f"{slug} rejected: {res['complexity']['rejection_reasons']}"

    lin = krs.stitch_key_recovery("aes", dist_rounds=3, r_in=1, r_out=1, attack_mode="linear_hull", empirical_trials=16)
    assert lin["attack_mode"] == "linear_hull"
    assert lin["complexity"]["linear_fft_accelerated"] is True
    assert lin["complexity"]["valid_attack"] is True

    dl = krs.stitch_key_recovery("speck", dist_rounds=7, r_in=1, r_out=1, attack_mode="differential_linear", empirical_trials=16)
    assert dl["attack_mode"] == "differential_linear"
    assert dl["complexity"]["valid_attack"] is True

    lab = krs.run_key_recovery_stitching_lab("all")
    assert lab["labs_total"] == 6
    assert lab["labs_verified"] == 6
    assert lab["all_verified"] is True


def test_copilot_sse_streaming_endpoint(tmp_path):
    db_path = tmp_path / "sse.sqlite3"
    init_db(db_path).close()
    app = create_app(db_path=db_path)
    client = app.test_client()

    resp = client.post(
        "/api/copilot/stream",
        json={"prompt": "分析 PRESENT 的 S 盒性质", "mode": "local"},
    )
    assert resp.status_code == 200
    assert "text/event-stream" in resp.content_type
    raw = resp.get_data(as_text=True)
    frames = []
    for line in raw.splitlines():
        if line.startswith("data:"):
            frames.append(json.loads(line[5:].strip()))
    types = [f.get("type") for f in frames]
    assert "plan_ready" in types
    assert "step_start" in types
    assert "step_done" in types
    assert "final" in types
    final_evt = next(f for f in frames if f.get("type") == "final")
    assert final_evt["result"]["status"] == "completed"


def test_library_web_upload_and_pending_card_distillation(monkeypatch, tmp_path):
    monkeypatch.setenv("SYMAGENT_LIBRARY_DIR", str(tmp_path / "lib_store"))
    db_path = tmp_path / "lib_web.sqlite3"
    init_db(db_path).close()
    app = create_app(db_path=db_path)
    client = app.test_client()

    sample_paper = (
        "Title: Differential and Linear Analysis of Reduced-Round AES-128\n"
        "Abstract: We present a 6-round differential distinguisher with probability 2^-48 "
        "and a 7-round key-recovery attack with time complexity 2^99 and data complexity 2^52.\n"
        "Theorem 1: Any 4-round AES differential trail activates at least 25 S-boxes due to MDS MixColumns.\n"
        "Table 1: 7-round AES-128 key recovery complexity summary.\n"
    ).encode("utf-8")

    resp = client.post(
        "/api/library/upload",
        data={
            "file": (io.BytesIO(sample_paper), "aes_reduced_2026.txt"),
            "title": "Reduced-Round AES Analysis 2026",
            "year": "2026",
            "venue": "CRYPTO",
            "auto_distill": "1",
            "use_llm": "0",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["ok"] is True
    paper_id = payload["paper"]["paper_id"]
    assert payload["distill"]["cards_created"] >= 1
    card = payload["distill"]["cards"][0]
    # Strict CipherLab discipline: auto-distilled cards MUST be pending, never auto-approved!
    assert card["status"] == "pending"
    assert "p.1" in card["body"]

    # Manual re-distill API works too
    resp2 = client.post(f"/api/library/paper/{paper_id}/distill", json={"use_llm": False})
    assert resp2.status_code == 200
    assert resp2.get_json()["ok"] is True

    # Usage & key-recovery pages render cleanly
    assert client.get("/usage").status_code == 200
    assert client.get("/library").status_code == 200
    assert client.get("/copilot").status_code == 200
