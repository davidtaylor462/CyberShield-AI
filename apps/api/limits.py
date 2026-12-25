"""Request size and rate limits."""

import time
from collections import deque

from fastapi import HTTPException, Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from apps.api.errors import error_response

MAX_BODY_BYTES = 64 * 1024
POSTS_PER_MINUTE = 10
DECISIONS_PER_MINUTE = 60


class BodyLimit:
    """Read the whole body up front and refuse it if it is too large."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        body = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > MAX_BODY_BYTES:
                await error_response(413, "request body is over 64 KB")(scope, receive, send)
                return
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)


class RateLimiter:
    """Sliding one-minute window shared by all POST routes of one process."""

    def __init__(self, per_minute: int = POSTS_PER_MINUTE) -> None:
        self.per_minute = per_minute
        self.times: deque[float] = deque()

    def check(self) -> None:
        now = time.monotonic()
        while self.times and now - self.times[0] >= 60:
            self.times.popleft()
        if len(self.times) >= self.per_minute:
            raise HTTPException(429, "too many requests; try again in a minute")
        self.times.append(now)


def limit_posts(request: Request) -> None:
    request.app.state.limiter.check()


def limit_decisions(request: Request) -> None:
    request.app.state.decision_limiter.check()
