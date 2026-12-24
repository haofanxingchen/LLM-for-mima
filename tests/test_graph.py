from symagent import graph, kb
from symagent.db import init_db


def _conn(tmp_path):
    conn = init_db(tmp_path / "graph.sqlite3")
    kb.ingest_all(conn)
    return conn


def test_build_graph_has_typed_nodes_and_provenance(tmp_path):
    conn = _conn(tmp_path)
    report = graph.build_dict(conn)
    assert report["stats"]["nodes"] > 100
    assert report["stats"]["edges"] > 100
    assert report["stats"]["node_types"]["cipher"] >= 10
    assert report["stats"]["node_types"]["attack"] > 0
    assert any(node["id"] == "cipher:sm4" for node in report["nodes"])
    assert any(
        edge["type"] == "reported_in" and edge["target"].startswith("paper:")
        for edge in report["edges"]
    )
    assert any(edge["type"] == "mentions" for edge in report["edges"])
    assert report["stats"]["node_types"]["method_card"] >= 20
    assert report["stats"]["node_types"]["category"] >= 11
    assert any(edge["type"] == "classified_as" for edge in report["edges"])
    assert any(edge["type"] == "in_category" for edge in report["edges"])
    assert any(edge["type"] == "related_method" for edge in report["edges"])
    assert any(edge["type"] == "uses_method_card" for edge in report["edges"])
    conn.close()


def test_focus_returns_neighbourhood_and_mermaid(tmp_path):
    conn = _conn(tmp_path)
    result = graph.focus(conn, "cipher:sm4", depth=1, max_nodes=80)
    assert result["ok"] is True
    assert result["center"]["id"] == "cipher:sm4"
    assert any(node["type"] == "attack" for node in result["nodes"])
    text = graph.focus_text(result)
    assert "cipher:sm4" in text
    mermaid = graph.to_mermaid(result)
    assert mermaid.startswith("flowchart")
    method_result = graph.focus(conn, "method_card:differential", depth=1, max_nodes=80)
    assert method_result["ok"] is True
    assert method_result["center"]["type"] == "method_card"
    conn.close()


def test_gap_radar_ranks_sm4_and_compares_like_with_like(tmp_path):
    conn = _conn(tmp_path)
    report = graph.gaps(conn, cipher="sm4")
    assert report["total"] == 1
    item = report["items"][0]
    assert item["cipher"] == "sm4"
    assert item["total_attacks"] > 0
    assert "differential" in item["best_known_by_type"]
    flag_ids = {flag["id"] for flag in item["flags"]}
    assert "baseline_only" in flag_ids
    assert "method_gap" not in flag_ids
    assert item["missing_methods"] == []
    markdown = graph.gaps_markdown(report)
    assert "# 研究缺口雷达" in markdown
    assert "sm4" in markdown
    conn.close()
