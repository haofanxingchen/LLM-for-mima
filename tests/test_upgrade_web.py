from symagent.cli import build_parser
from symagent.web.app import create_app


def test_new_pages_and_apis_render():
    client = create_app().test_client()
    for url, marker in [
        ("/library", "全文文献库"),
        ("/living-memory", "活记忆"),
        ("/team", "多角色研究团队"),
        ("/distill", "论文蒸馏选材"),
    ]:
        resp = client.get(url)
        assert resp.status_code == 200, url
        assert marker in resp.get_data(as_text=True), url
    assert client.get("/api/roles").status_code == 200
    assert len(client.get("/api/roles").get_json()) >= 8
    assert len(client.get("/api/skills").get_json()) >= 7
    assert client.get("/api/living-memory").status_code == 200
    assert client.get("/api/library").status_code == 200
    assert client.get("/api/library/search?q=present").status_code == 200
    assert client.get("/api/team-runs").status_code == 200
    assert client.get("/api/distill/select?limit=11&per_category=1").status_code == 200
    assert client.get("/team/999999").status_code == 404
    lib_search = client.get("/library?q=PRESENT")
    assert lib_search.status_code == 200
    assert "检索结果" in lib_search.get_data(as_text=True)
    assert client.get("/library/paper/does-not-exist").status_code == 404
    assert client.post("/library/card/999999/review", data={"action": "approve"}).status_code == 404


def test_cli_parser_includes_new_commands():
    parser = build_parser()
    for cmd in ["living-memory", "library-add", "library-search", "library-read",
                "library-card-add", "library-card-review", "compute-submit", "compute-list",
                "roles", "skills", "team", "team-resume", "distill-select", "distill-export"]:
        assert cmd in parser._subparsers._group_actions[0].choices
