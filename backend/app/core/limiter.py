from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Deque

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_requests: int, window_seconds: int) -> None:
        super().__init__(app)
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, Deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        if not request.url.path.startswith("/api") or request.method == "OPTIONS":
            return await call_next(request)

        client_host = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "unknown")
        bucket = self._buckets[client_host]
        now = time.time()

        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            return JSONResponse(
                {"detail": "Rate limit exceeded. Please retry later."},
                status_code=429,
            )

        bucket.append(now)
        return await call_next(request)
