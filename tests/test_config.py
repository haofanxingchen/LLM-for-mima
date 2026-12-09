import os

from symagent import config


def test_provider_resolution_from_provider_file(tmp_path, monkeypatch):
    providers = tmp_path / "providers.yaml"
    providers.write_text(
        "providers:\n"
        "  deepseek:\n"
        "    base_url: https://api.deepseek.com/v1\n"
        "    api_key_env: DEEPSEEK_API_KEY\n"
        "    model: deepseek-chat\n",
        encoding="utf-8",
    )
    platform = tmp_path / "platform.yaml"
    platform.write_text(
        "llm:\n"
        "  provider: deepseek\n"
        "  base_url: ''\n"
        "  model: ''\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(config, "PROVIDERS_PATH", providers)
    monkeypatch.setattr(config, "CONFIG_PATH", platform)
    monkeypatch.setattr(config, "ENV_PATH", tmp_path / ".env")
    monkeypatch.delenv("SYMAGENT_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("SYMAGENT_LLM_MODEL", raising=False)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    cfg = config.load_config()
    assert cfg["llm"]["provider"] == "deepseek"
    assert cfg["llm"]["base_url"] == "https://api.deepseek.com/v1"
    assert cfg["llm"]["model"] == "deepseek-chat"
    assert cfg["llm"]["api_key"] == "test-key"


def test_sandbox_env_strips_secrets(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "secret")
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    monkeypatch.setenv("SYMAGENT_SAFE", "ok")
    env = config.sandbox_env()
    assert "DEEPSEEK_API_KEY" not in env
    assert "GITHUB_TOKEN" not in env
    assert env["SYMAGENT_SAFE"] == "ok"
    assert "src" in env["PYTHONPATH"]
