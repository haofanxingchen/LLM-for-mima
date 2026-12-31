"""Wave-41 Tests: AI Director Single-Researcher Retry (preserving Clean-Room isolation),
One-Click Attach Director Run to Persistent Research Project Hub, Run Cost Telemetry,
and Overleaf Paper Drafter Embedded Related-Work SOTA booktabs Table with 1-to-1 BibTeX.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from symagent import director, kb, paper_drafter
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def _extract_cite_keys(tex: str) -> set[str]:
    keys: set[str] = set()
    for m in re.finditer(r"\\cite\{([^}]+)\}", tex):
        for k in m.group(1).split(","):
            ks = k.strip()
            if ks:
                keys.add(ks)
    return keys


def _extract_bib_keys(bib: str) -> set[str]:
    return {m.group(1).strip() for m in re.finditer(r"@\w+\{([^,\s]+),", bib)}


def test_wave41_director_retry_attach_and_overleaf_sota(tmp_path: Path):
    db_path = tmp_path / "wave41.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        res = director.run_autonomous_research(
            conn,
            "研究 Ascon-AEAD128 的缩减轮差分-线性与密钥承诺安全边界",
            mode="local",
            online_prior_art=False,
            max_researchers=4,
            parallel=False,
            workspace=tmp_path / "ws",
        )
        assert res["ok"] is True
        run_id = res["id"]
        assert isinstance(res["charter"].get("cost_telemetry"), dict)

        # Find the clean_room verifier researcher and retry ONLY them
        cr = next(r for r in res["roster"] if r.get("isolation") == "clean_room")
        ret = director.retry_director_researcher(conn, run_id, cr["id"], mode="local", workspace=tmp_path / "ws")
        assert ret["ok"] is True
        assert ret["isolation_preserved"] == "clean_room"
        assert ret["researcher"]["retried_count"] == 1
        assert any(d["decision"].startswith("RETRY_") for d in ret["run"]["decisions"])

        # One-click attach Director run to auto-created Research Project
        att = director.attach_director_run_to_project(conn, run_id)
        assert att["ok"] is True
        assert att["created_new_project"] is True
        assert att["project_url"].startswith("/projects/")
        assert any(it["kind"] == "director_run" and it["item_ref"] == str(run_id) for it in att["project"]["items"])

        # Overleaf Paper Drafter embeds SOTA booktabs table + live KB counts + strict 1-to-1 BibTeX
        for style in ("zh_thesis", "iacr_lncs"):
            draft = paper_drafter.draft_paper_from_director_run(conn, run_id, style=style)
            assert draft["ok"] is True
            assert draft["sota_table_included"] is True
            assert "ascon" in " ".join(draft["sota_ciphers"])
            assert "356 算法" not in draft["tex"]
            assert "\\toprule" in draft["tex"] and "\\bottomrule" in draft["tex"]
            cited = _extract_cite_keys(draft["tex"])
            defined = _extract_bib_keys(draft["bib"])
            assert cited, "expected at least one \\cite{...} key in drafted LaTeX"
            missing = cited - defined
            assert not missing, f"ungrounded BibTeX keys in {style}: {missing}"
    finally:
        conn.close()

    # Verify new Web API endpoints & ?run_id= auto-loader
    client = create_app(db_path=db_path).test_client()
    r_page = client.get(f"/director?run_id={run_id}")
    assert r_page.status_code == 200
    html = r_page.get_data(as_text=True)
    assert "dir-attach-proj" in html and "INITIAL_RUN_ID" in html

    r_retry = client.post(
        f"/api/director/runs/{run_id}/retry-researcher",
        json={"researcher_id": cr["id"], "mode": "local"},
    )
    assert r_retry.status_code == 200
    assert r_retry.get_json()["researcher"]["retried_count"] == 2

    r_att = client.post(
        f"/api/director/runs/{run_id}/attach-project",
        json={"project_title": "Wave41 Web Archived Study"},
    )
    assert r_att.status_code == 200
    assert r_att.get_json()["ok"] is True
