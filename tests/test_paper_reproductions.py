from __future__ import annotations

from pathlib import Path

from symagent import skills
from symagent.analysis import paper_reproductions as pr

# Fast representative smoke subset spanning all categories (A-K, MILP/SAT/AI/Hash)
# so CI stays fast; full 60-paper suite is runnable via `symagent paper-repro --all`.
FAST_SMOKE_SLUGS = (
    "biham1990differential",
    "bogdanov2011zero",
    "eprint-2018-527",
    "baron2019dlct",
    "courtois2000xl",
    "eprint-2024-064",
    "biryukov1999slide",
    "leander2011invariant",
    "wang2005sha1",
    "kelsey2005secondpreimage",
    "khovratovich2010rotational",
    "dinur2009cube",
    "mendel2009rebound",
    "gilbert2010supersbox",
    "doi-10-1007-11761679-12",
    "bertoni2013keccak",
    "carlet2020boolean-functions",
    "lipmaa2001addition",
    "eprint-2026-1997",
    "eprint-2025-1443",
    # Batch 3 stream & block cipher smoke coverage
    "eprint-2019-1352",
    "eprint-2025-222",
    "eprint-2025-1330",
    "eprint-2024-1230",
    "sule2026localinversion",
    "eprint-2026-1865",
)


def test_100_paper_reproductions_registered_and_smoke_verified():
    slugs = pr.list_reproductions()
    assert len(slugs) == 100
    for slug in FAST_SMOKE_SLUGS:
        res = pr.run_reproduction(slug)
        assert res.get("verified") is True, f"reproduction failed: {slug} -> {res}"


def test_all_105_paper_skill_playbooks_strictly_valid():
    rows = skills.list_skills()
    paper_rows = [r for r in rows if r["name"].startswith("paper-")]
    assert len(paper_rows) >= 105
    for row in paper_rows:
        text = Path(row["path"]).read_text(encoding="utf-8")
        check = skills.validate_skill_text(text, strict=True)
        assert check["valid"], f"skill {row['name']} failed strict validation: {check}"
        assert "\x07" not in text and "\x08" not in text, f"control char in {row['name']}"
        assert "## 2. 论文核心思想" in text
        assert "## 3. 平台复现思路" in text
        assert "## 4. 复现关键要点" in text
