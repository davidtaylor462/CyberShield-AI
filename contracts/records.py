"""Data that enters the system: alerts, telemetry, assets and reputation."""

from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    IPvAnyAddress,
    JsonValue,
    field_validator,
    model_validator,
)

from contracts.base import Severity


def _has_nul(value: object) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_has_nul(part) for pair in value.items() for part in pair)
    return isinstance(value, list) and any(_has_nul(item) for item in value)


class Alert(BaseModel):
    """A security alert as submitted. All of it is untrusted."""

    source: str = Field(min_length=1, max_length=100)
    external_id: str = Field(min_length=1, max_length=200)
    rule_name: str = Field(min_length=1, max_length=200)
    severity: Severity
    occurred_at: AwareDatetime
    user: str | None = Field(default=None, max_length=200)
    host: str | None = Field(default=None, max_length=200)
    source_ip: IPvAnyAddress | None = None
    description: str = Field(max_length=4000)
    raw: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def no_nul(cls, value: object) -> object:
        if _has_nul(value):  # PostgreSQL cannot store it
            raise ValueError("text must not contain the NUL character")
        return value

    @field_validator("occurred_at", mode="before")
    @classmethod
    def written_out(cls, value: object) -> object:
        number = isinstance(value, int | float)
        if number or (isinstance(value, str) and value.replace(".", "", 1).isdigit()):
            raise ValueError("use an ISO 8601 date and time with a time zone")
        return value

    @field_validator("user", "host", mode="before")
    @classmethod
    def blank_is_absent(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value


class LogEvent(BaseModel):
    """One telemetry record."""

    id: str
    occurred_at: AwareDatetime
    category: str
    user: str | None = None
    host: str | None = None
    source_ip: IPvAnyAddress | None = None
    message: str = Field(max_length=2000)
    data: dict[str, JsonValue] = Field(default_factory=dict)


class AssetRecord(BaseModel):
    """A user or host from the inventory."""

    name: str
    type: Literal["user", "host"]
    owner: str | None = None
    criticality: int = Field(ge=1, le=4)
    privilege: int = Field(ge=0, le=2)


class Reputation(BaseModel):
    """What a threat-intelligence provider says about an indicator."""

    indicator: str
    provider: str
    score: int = Field(ge=0, le=100)
    labels: list[str] = Field(default_factory=list)
    last_seen: AwareDatetime | None = None


class Indicator(BaseModel):
    """Something that can be looked up."""

    kind: Literal["ip", "domain", "hash"]
    value: str
    shareable: bool = False  # may be sent to an outside reputation service
