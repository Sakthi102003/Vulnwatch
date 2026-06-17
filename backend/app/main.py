from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.core.limiter import RateLimitMiddleware
from app.db.postgres import create_database
from app.routers.auth import router as auth_router
from app.routers.report import router as report_router
from app.routers.scan import router as scan_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    engine, session_maker = await create_database(settings)
    app.state.db_engine = engine
    app.state.session_maker = session_maker
    try:
        yield
    finally:
        await engine.dispose()


settings = get_settings()
app = FastAPI(title=settings.app_name, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(RateLimitMiddleware, max_requests=settings.rate_limit_requests, window_seconds=settings.rate_limit_window_seconds)

app.include_router(auth_router, prefix=settings.api_v1_prefix)
app.include_router(scan_router, prefix=settings.api_v1_prefix)
app.include_router(report_router, prefix=settings.api_v1_prefix)


@app.get("/")
async def root():
    return {"service": "VulnWatch API", "status": "ok"}
