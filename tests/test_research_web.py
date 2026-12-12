from symagent.web.app import create_app


def test_research_page_renders_context_and_gap_radar():
    client = create_app().test_client()
    response = client.get("/research?cipher=sm4&method=differential&budget=8000")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "研究上下文包" in body
    assert "声明契约" in body
    assert "缺口雷达" in body


def test_graph_and_context_apis_are_json():
    client = create_app().test_client()
    graph_response = client.get("/api/graph?focus=cipher:sm4&depth=1")
    assert graph_response.status_code == 200
    data = graph_response.get_json()
    assert data["ok"] is True
    assert data["center"]["id"] == "cipher:sm4"

    context_response = client.get("/api/research/context?cipher=gift&method=linear&budget=5000")
    assert context_response.status_code == 200
    context_data = context_response.get_json()
    assert context_data["cipher"] == "gift"
    assert "任务与能力边界" in context_data["markdown"]


def test_contract_api_reports_verdict():
    from symagent.db import init_db, query_one
    from symagent.research import pipeline

    conn = init_db()
    row = query_one(conn, "SELECT id FROM experiments ORDER BY id LIMIT 1")
    if row is None:
        from symagent import kb

        kb.ingest_all(conn)
        pipeline.run_vector_experiments(conn)
        row = query_one(conn, "SELECT id FROM experiments ORDER BY id LIMIT 1")
    client = create_app().test_client()
    response = client.get(f"/api/contract/{row['id']}")
    assert response.status_code == 200
    data = response.get_json()
    assert "verdict" in data
    assert "checks" in data


def test_scorecard_api_reports_overall():
    client = create_app().test_client()
    response = client.get("/api/scorecard")
    assert response.status_code == 200
    data = response.get_json()
    assert "overall" in data["scores"]
    assert data["kb"]["ciphers"] >= 10


def test_candidates_and_eval_pages_render():
    client = create_app().test_client()
    candidates = client.get("/candidates")
    assert candidates.status_code == 200
    assert "文献抽取候选" in candidates.get_data(as_text=True)

    evaluation = client.get("/eval")
    assert evaluation.status_code == 200
    assert "Agent / 平台评测" in evaluation.get_data(as_text=True)

    scorecard = client.get("/scorecard")
    assert scorecard.status_code == 200
    assert "研究就绪度评分卡" in scorecard.get_data(as_text=True)

    games = client.get("/games")
    assert games.status_code == 200
    assert "差分区分器挑战" in games.get_data(as_text=True)

    sessions = client.get("/agent-sessions")
    assert sessions.status_code == 200
    assert "Agent 会话" in sessions.get_data(as_text=True)
    assert client.get("/api/agent-sessions").status_code == 200
    assert client.get("/api/agent-sessions/999999").status_code == 404
