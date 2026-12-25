import re

from scripts.make_env import main


def test_missing_values_are_added_and_existing_ones_kept(tmp_path):
    env = tmp_path / ".env"
    env.write_text("POSTGRES_PASSWORD=keep\nAPI_TOKEN=mine\nANTHROPIC_API_KEY=k\n")
    main(env)
    text = env.read_text()
    assert "POSTGRES_PASSWORD=keep\n" in text and "API_TOKEN=mine\n" in text
    assert "ANTHROPIC_API_KEY=k\n" in text
    found = re.search(r"^RESPONDER_DATABASE_URL=postgresql\+psycopg://responder:(\w+)@", text, re.M)
    assert found and f"RESPONDER_DB_PASSWORD={found[1]}\n" in text
    assert env.stat().st_mode & 0o777 == 0o600
    main(env)
    assert env.read_text() == text
