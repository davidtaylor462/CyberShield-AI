"""The ATT&CK techniques a finding may be labelled with."""

import json
from functools import cache
from pathlib import Path

from contracts import Technique

FILE = Path(__file__).parent / "techniques.json"


def entries() -> list[dict[str, str]]:
    return json.loads(FILE.read_text())["techniques"]


@cache
def load() -> dict[str, Technique]:
    return {entry["id"]: Technique.model_validate(entry) for entry in entries()}
