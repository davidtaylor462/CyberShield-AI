"""Shared vocabulary."""

from typing import Literal

Verdict = Literal["malicious", "suspicious", "benign", "inconclusive"]
Level = Literal["low", "medium", "high"]
Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_ORDER: tuple[Severity, ...] = ("low", "medium", "high", "critical")
