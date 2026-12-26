"""Application settings, read from the environment."""

from typing import Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from intelligence.sharing import domain_list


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
    internal_domains: str = ""  # comma-separated
    model_cache: str = "~/.cache/cybershield/models"  # the embedding model
    model_offline: bool = False  # never download it
    virustotal_api_key: SecretStr = SecretStr("")
    abuseipdb_api_key: SecretStr = SecretStr("")
    otx_api_key: SecretStr = SecretStr("")

    def sources(self) -> dict[str, str]:
        """What the threat-intelligence server is told; empty values are left out."""
        values = {
            "VIRUSTOTAL_API_KEY": self.virustotal_api_key.get_secret_value(),
            "ABUSEIPDB_API_KEY": self.abuseipdb_api_key.get_secret_value(),
            "OTX_API_KEY": self.otx_api_key.get_secret_value(),
            "INTERNAL_DOMAINS": self.internal_domains,
        }
        return {name: value for name, value in values.items() if value}

    def internal_domain_list(self) -> tuple[str, ...]:
        return domain_list(self.internal_domains)

    @field_validator("internal_domains")
    @classmethod
    def readable(cls, value: str) -> str:
        domain_list(value)
        return value
