from symagent import evals


def test_offline_suite_passes():
    report = evals.run_offline()
    assert report["suite"] == "offline"
    assert report["ok"] is True, [t for t in report["tasks"] if t["status"] != "pass"]
    assert report["total"] >= 7
    assert report["score"] == 100.0
    assert all(t["checks"] for t in report["tasks"])


def test_offline_markdown_and_report_writer(tmp_path):
    report = evals.run_offline()
    markdown = evals.to_markdown(report)
    assert "# SymAgent Agent 评测" in markdown
    assert "offline_context" in markdown
    paths = evals.write_report(report, out=str(tmp_path / "eval.md"),
                               json_out=str(tmp_path / "eval.json"))
    assert (tmp_path / "eval.md").exists()
    assert (tmp_path / "eval.json").exists()
    assert paths["markdown"].endswith("eval.md")


def test_live_requires_llm_configuration(monkeypatch):
    monkeypatch.setattr(evals, "load_config", lambda: {"llm": {}})
    report = evals.run_live(limit=1)
    assert report["ok"] is False
    assert "LLM not configured" in report["error"]
