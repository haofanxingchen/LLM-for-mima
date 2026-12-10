from symagent import coverage
from symagent.db import init_db


def test_paper_coverage_reports_years_and_gaps(tmp_path):
    conn = init_db(tmp_path / "coverage.sqlite3")
    from symagent import kb

    kb.ingest_all(conn)
    conn.execute("DELETE FROM papers WHERE category='1.1' AND subcategory='E'")
    conn.execute(
        "INSERT INTO papers (slug,title,year,category,subcategory,status) "
        "VALUES ('test-old-integral','Old Integral Paper',2020,'1.1','E','seed')"
    )
    conn.commit()
    report = coverage.paper_coverage(conn, start_year=2024, end_year=2026)
    assert report["total_papers"] > 0
    assert report["recent_papers"] > 0
    assert [row["year"] for row in report["years"]] == [2024, 2025, 2026]
    assert sum(row["count"] for row in report["years"]) == report["recent_papers"]
    assert any(row["category"] == "1.1" for row in report["categories"])
    gaps = {(row["category"], row["subcategory"]) for row in report["gaps"]["missing_subcategories"]}
    assert ("1.1", "E") in gaps
    markdown = coverage.to_markdown(report)
    assert "文献覆盖报告" in markdown
    assert "| 2024 |" in markdown
    assert "1.1 | E" in markdown


def test_paper_coverage_can_exclude_benchmarks(tmp_path):
    conn = init_db(tmp_path / "coverage-no-bench.sqlite3")
    from symagent import kb

    kb.ingest_all(conn)
    report = coverage.paper_coverage(conn, start_year=2024, end_year=2026, include_benchmark=False)
    assert all(row["benchmark"] == 0 for row in report["years"])
    assert sum(row["count"] for row in report["years"]) == report["recent_papers"]
