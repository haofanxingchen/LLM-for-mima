from __future__ import annotations

from symagent.web import app as web_app


def test_create_app_initializes_db_once_and_uses_env_secret(monkeypatch):
    init_calls = {"count": 0}
    real_init = web_app.init_db

    def counted_init(*args, **kwargs):
        init_calls["count"] += 1
        return real_init(*args, **kwargs)

    monkeypatch.setattr(web_app, "init_db", counted_init)
    monkeypatch.setenv("SYMAGENT_WEB_SECRET_KEY", "test-secret-key-xyz")

    app = web_app.create_app()
    assert app.secret_key == "test-secret-key-xyz"
    assert init_calls["count"] == 1

    client = app.test_client()
    for path in ("/", "/ciphers", "/literature", "/benchmarks", "/standards", "/api/skills"):
        resp = client.get(path)
        assert resp.status_code == 200, f"GET {path} returned {resp.status_code}"

    # Per-request DB access should use connect(), not re-run init_db().
    assert init_calls["count"] == 1


def test_create_app_random_secret_when_unconfigured(monkeypatch):
    monkeypatch.delenv("SYMAGENT_WEB_SECRET_KEY", raising=False)
    app1 = web_app.create_app()
    app2 = web_app.create_app()
    assert app1.secret_key != "symagent-local"
    assert len(app1.secret_key) >= 32
    assert app1.secret_key != app2.secret_key
