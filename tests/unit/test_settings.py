from apps.api.settings import Settings


def test_empty_values_copied_from_the_example_file_use_defaults(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for name, value in {
        "DATABASE_URL": "postgresql+psycopg://a:b@h/d",
        "TOOLS_DATABASE_URL": "postgresql+psycopg://a:b@h/d",
        "RESPONDER_DATABASE_URL": "postgresql+psycopg://a:b@h/d",
        "API_TOKEN": "t",
        "DEMO_MODE": "",
        "LLM_MODE": "",
    }.items():
        monkeypatch.setenv(name, value)
    settings = Settings()
    assert settings.demo_mode is False and settings.llm_mode == "real"


def settings_with(**values):
    return Settings(
        _env_file=None,
        database_url="d",
        tools_database_url="t",
        responder_database_url="r",
        api_token="a",
        **values,
    )


def test_tracing_is_off_by_default(monkeypatch):
    for name in ("TRACE_ENDPOINT", "TRACE_CONTENT"):
        monkeypatch.delenv(name, raising=False)
    settings = settings_with()
    assert settings.trace_endpoint == "" and settings.trace_content is False


def test_trace_headers_are_secret():
    settings = settings_with(trace_headers="Authorization=Basic topsecret")
    assert "topsecret" not in repr(settings)
