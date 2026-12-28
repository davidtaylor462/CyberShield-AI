"""Application settings, read from the environment."""

from datetime import timedelta
from typing import Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from intelligence.intake.rules import Limits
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
    kafka_bootstrap: str = ""  # empty: nothing arrives on its own
    intake_topic: str = "wazuh.alerts"
    intake_trigger_level: int = 10
    intake_settle_seconds: int = 60
    intake_window_minutes: int = 60
    intake_per_hour: int = 6
    intake_per_day: int = 20
    intake_expire_hours: int = 24
    intake_keep_days: int = 30
    trace_endpoint: str = ""  # full OTLP/HTTP traces URL; empty: tracing is off
    trace_headers: SecretStr = SecretStr("")  # name=value,name2=value2
    trace_content: bool = False  # prompts, evidence, tool results and error messages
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

    def intake_limits(self) -> Limits:
        return Limits(
            trigger_level=self.intake_trigger_level,
            settle=timedelta(seconds=self.intake_settle_seconds),
            window=timedelta(minutes=self.intake_window_minutes),
            per_hour=self.intake_per_hour,
            per_day=self.intake_per_day,
            expire=timedelta(hours=self.intake_expire_hours),
            keep=timedelta(days=self.intake_keep_days),
        )

    def internal_domain_list(self) -> tuple[str, ...]:
        return domain_list(self.internal_domains)

    @field_validator("internal_domains")
    @classmethod
    def readable(cls, value: str) -> str:
        domain_list(value)
        return value
