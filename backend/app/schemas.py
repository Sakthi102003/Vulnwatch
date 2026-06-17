from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, EmailStr, Field


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class ScanStatus(str, Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserPublic(BaseModel):
    id: str
    email: EmailStr
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserPublic


class ScanStartRequest(BaseModel):
    target_url: str = Field(min_length=4, max_length=2048)


class VulnerabilityFinding(BaseModel):
    name: str
    description: str
    severity: Severity
    affected_url: str
    recommended_fix: str
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    evidence: str | None = None
    metadata: dict[str, Any] | None = None


class ScanStartResponse(BaseModel):
    id: str
    user_id: str
    target_url: str
    status: ScanStatus
    progress: int
    risk_score: int
    risk_label: str
    vulnerabilities: list[VulnerabilityFinding]
    created_at: datetime
    updated_at: datetime


class ScanHistoryItem(BaseModel):
    id: str
    user_id: str
    target_url: str
    status: ScanStatus
    progress: int
    risk_score: int
    risk_label: str
    created_at: datetime
    updated_at: datetime
    vulnerability_count: int = 0


class ScanDetailResponse(ScanStartResponse):
    pass


class DashboardSummary(BaseModel):
    total_scans: int
    critical_vulnerabilities: int
    high_vulnerabilities: int
    medium_vulnerabilities: int
    low_vulnerabilities: int
    recent_scans: list[ScanHistoryItem]


class PdfMessage(BaseModel):
    message: str
