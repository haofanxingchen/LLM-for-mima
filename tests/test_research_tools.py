from symagent import kb
from symagent.agent.tools import TOOL_SCHEMAS, ToolContext, execute_tool
from symagent.db import init_db


def test_new_research_tools_are_exposed():
    names = {item["function"]["name"] for item in TOOL_SCHEMAS}
    assert {
        "get_research_context", "get_knowledge_graph", "get_research_memory",
        "check_claim_contract", "extract_kb_record",
    }.issubset(names)


def test_research_context_and_graph_tools(tmp_path):
    conn = init_db(tmp_path / "tools.sqlite3")
    kb.ingest_all(conn)
    ctx = ToolContext(conn=conn)
    context_result = execute_tool(
        "get_research_context",
        {"cipher": "sm4", "method": "differential", "budget_chars": 6000},
        ctx,
    )
    assert context_result["ok"] is True
    assert "声明契约" in context_result["result"]["markdown"]

    graph_result = execute_tool(
        "get_knowledge_graph",
        {"focus": "cipher:sm4", "depth": 1, "max_nodes": 40},
        ctx,
    )
    assert graph_result["ok"] is True
    assert graph_result["result"]["center"]["id"] == "cipher:sm4"

    bad_plan = execute_tool(
        "create_plan",
        {"title": "bad", "spec": {"type": "research", "cipher": "gift",
                                  "method": "linear-hull", "max_rounds": 5}},
        ctx,
    )
    assert bad_plan["ok"] is False
    good_plan = execute_tool(
        "create_plan",
        {"title": "gift linear hull", "spec": {"type": "linear_hull", "cipher": "gift",
                                               "rounds": 5, "max_trails": 4}},
        ctx,
    )
    assert good_plan["ok"] is True
    assert good_plan["result"]["status"] == "proposed"
    conn.close()
