from __future__ import annotations

from pathlib import Path

from symagent import skills
from symagent.analysis import paper_reproductions as pr


def test_all_20_paper_reproductions_verified():
    slugs = pr.list_reproductions()
    assert len(slugs) == 20
    summary = pr.run_all_reproductions()
    assert summary["total"] == 20
    assert summary["passed"] == 20, [
        r["paper"] for r in summary["results"] if not r.get("verified")
    ]
    assert summary["all_verified"] is True


def test_all_25_paper_skill_playbooks_strictly_valid():
    rows = skills.list_skills()
    paper_rows = [r for r in rows if r["name"].startswith("paper-")]
    assert len(paper_rows) >= 25
    for row in paper_rows:
        text = Path(row["path"]).read_text(encoding="utf-8")
        check = skills.validate_skill_text(text, strict=True)
        assert check["valid"], f"skill {row['name']} failed strict validation: {check}"
        assert "## 2. 论文核心思想" in text
        assert "## 3. 平台复现思路" in text
        assert "## 4. 复现关键要点" in text
