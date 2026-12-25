"""Remove credentials from text before it is logged or stored."""

import re

SECRETS = re.compile(
    r"sk-ant-[A-Za-z0-9_\-]+"
    r"|Bearer\s+[A-Za-z0-9._\-]+"
    r"|(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"  # user:password in a URL
)


def redact(text: str) -> str:
    return SECRETS.sub("[redacted]", text)
