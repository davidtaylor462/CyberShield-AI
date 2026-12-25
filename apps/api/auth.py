"""Bearer token check."""

import secrets

from fastapi import HTTPException, Request


def require_token(request: Request) -> None:
    """Refuse requests without the configured token."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    expected = request.app.state.settings.api_token.get_secret_value()
    if scheme.lower() != "bearer" or not secrets.compare_digest(token.encode(), expected.encode()):
        raise HTTPException(401, "missing or invalid token")
