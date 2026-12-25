"""Write a local .env with random development secrets. Never overwrites an existing file."""

import secrets
from pathlib import Path

ENV = Path(__file__).resolve().parent.parent / ".env"


def main() -> None:
    """Create .env if it does not exist."""
    if ENV.exists():
        print(".env already exists; left unchanged")
        return
    owner, app, tools = (secrets.token_hex(16) for _ in range(3))
    host = "127.0.0.1:5432/cybershield"
    ENV.write_text(
        f"POSTGRES_PASSWORD={owner}\n"
        f"APP_DB_PASSWORD={app}\n"
        f"TOOLS_DB_PASSWORD={tools}\n"
        f"MIGRATION_DATABASE_URL=postgresql+psycopg://postgres:{owner}@{host}\n"
        f"DATABASE_URL=postgresql+psycopg://app:{app}@{host}\n"
        f"TOOLS_DATABASE_URL=postgresql+psycopg://tools_ro:{tools}@{host}\n"
        f"API_TOKEN={secrets.token_urlsafe(24)}\n"
        "DEMO_MODE=true\n"
        "LLM_MODE=real\n"
    )
    ENV.chmod(0o600)
    print("wrote .env")


if __name__ == "__main__":
    main()
