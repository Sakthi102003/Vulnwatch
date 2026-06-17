from __future__ import annotations

from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "VulnWatch API"
    api_v1_prefix: str = "/api"
    environment: str = "development"

    database_url: str = "sqlite+aiosqlite:///./vulnwatch.db"
    database_echo: bool = False

    jwt_secret: str = Field(default="change-me-in-production")
    jwt_algorithm: str = "HS256"
    access_token_exp_minutes: int = 60

    cors_origins: str = "http://localhost:5173"
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60

    nmap_enabled: bool = False
    ssllabs_enabled: bool = True
    zap_enabled: bool = False
    zap_api_url: str | None = None
    zap_api_key: str | None = None

    frontend_url: str = "http://localhost:5173"
    scan_timeout_seconds: int = 20
    max_scan_findings: int = 200
    demo_user_email: str = "guest@vulnwatch.local"

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
