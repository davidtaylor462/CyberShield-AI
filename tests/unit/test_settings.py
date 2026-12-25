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
