"""Application settings, read from the environment."""

from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration. Secrets never have defaults."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    database_url: str
    migration_database_url: str = ""
    tools_database_url: str
    responder_database_url: str
    api_token: SecretStr
    demo_mode: bool = False
    llm_mode: Literal["real", "fake"] = "real"
