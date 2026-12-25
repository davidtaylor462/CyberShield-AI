"""Write a local .env with random development secrets.

Existing values are never changed; variables that are missing are added.
"""

import secrets
from pathlib import Path

ENV = Path(__file__).resolve().parent.parent / ".env"
HOST = "127.0.0.1:5432/cybershield"
# (password variable, URL variable, database role)
ROLES = (
    ("POSTGRES_PASSWORD", "MIGRATION_DATABASE_URL", "postgres"),
    ("APP_DB_PASSWORD", "DATABASE_URL", "app"),
    ("TOOLS_DB_PASSWORD", "TOOLS_DATABASE_URL", "tools_ro"),
    ("RESPONDER_DB_PASSWORD", "RESPONDER_DATABASE_URL", "responder"),
)


def _additions(present: dict[str, str]) -> dict[str, str]:
    added: dict[str, str] = {}
    for password_name, url_name, role in ROLES:
        password = present.get(password_name) or secrets.token_hex(16)
        if password_name not in present:
            added[password_name] = password
        if url_name not in present:
            added[url_name] = f"postgresql+psycopg://{role}:{password}@{HOST}"
    defaults = {
        "API_TOKEN": secrets.token_urlsafe(24),
        "DEMO_MODE": "true",
        "LLM_MODE": "real",
    }
    return added | {name: value for name, value in defaults.items() if name not in present}


def main(path: Path = ENV) -> None:
    """Create `path`, or add what it lacks."""
    text = path.read_text() if path.exists() else ""
    lines = (line.partition("=") for line in text.splitlines() if not line.startswith("#"))
    added = _additions({name: value for name, separator, value in lines if separator})
    if not added:
        print(f"{path.name} is complete; left unchanged")
        return
    if text and not text.endswith("\n"):
        text += "\n"
    path.touch(mode=0o600)
    path.chmod(0o600)
    path.write_text(text + "".join(f"{name}={value}\n" for name, value in added.items()))
    print(f"added {', '.join(added)} to {path.name}")


if __name__ == "__main__":
    main()
