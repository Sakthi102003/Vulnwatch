from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.schemas import DashboardSummary, ScanDetailResponse, ScanHistoryItem, UserPublic, VulnerabilityFinding

from .postgres import ScanORM, UserORM


def _serialize_user(document: UserORM | None) -> dict[str, Any] | None:
    if not document:
        return None
    return {
        "id": document.id,
        "email": document.email,
        "created_at": document.created_at,
        "password_hash": document.password_hash,
    }


def _serialize_scan(document: ScanORM | None) -> dict[str, Any] | None:
    if not document:
        return None

    vulnerabilities = [VulnerabilityFinding(**finding) for finding in document.vulnerabilities or []]
    created_at = document.created_at or datetime.now(timezone.utc)
    updated_at = document.updated_at or created_at

    return {
        "id": document.id,
        "user_id": document.user_id,
        "target_url": document.target_url,
        "status": document.status,
        "progress": document.progress,
        "risk_score": document.risk_score,
        "risk_label": document.risk_label,
        "vulnerabilities": vulnerabilities,
        "created_at": created_at,
        "updated_at": updated_at,
        "error": document.error,
    }


class UserRepository:
    def __init__(self, database: AsyncSession) -> None:
        self.session = database

    async def create_user(self, email: str, password_hash: str) -> dict[str, Any]:
        user = UserORM(email=email.lower(), password_hash=password_hash)
        self.session.add(user)
        await self.session.commit()
        await self.session.refresh(user)
        serialized = _serialize_user(user)
        assert serialized is not None
        return serialized

    async def find_by_email(self, email: str) -> dict[str, Any] | None:
        result = await self.session.execute(select(UserORM).where(UserORM.email == email.lower()))
        return _serialize_user(result.scalar_one_or_none())

    async def find_by_id(self, user_id: str) -> dict[str, Any] | None:
        result = await self.session.execute(select(UserORM).where(UserORM.id == user_id))
        return _serialize_user(result.scalar_one_or_none())

    def to_public(self, document: dict[str, Any]) -> UserPublic:
        return UserPublic(id=document["id"], email=document["email"], created_at=document["created_at"])


class ScanRepository:
    def __init__(self, database: AsyncSession) -> None:
        self.session = database

    async def create_scan(self, user_id: str, target_url: str) -> dict[str, Any]:
        scan = ScanORM(
            user_id=user_id,
            target_url=target_url,
            status="queued",
            progress=0,
            risk_score=0,
            risk_label="Secure",
            vulnerabilities=[],
        )
        self.session.add(scan)
        await self.session.commit()
        await self.session.refresh(scan)
        serialized = _serialize_scan(scan)
        assert serialized is not None
        return serialized

    async def update_scan(self, scan_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        result = await self.session.execute(select(ScanORM).where(ScanORM.id == scan_id))
        scan = result.scalar_one_or_none()
        if not scan:
            return None

        for key, value in payload.items():
            if hasattr(scan, key):
                setattr(scan, key, value)

        scan.updated_at = datetime.now(timezone.utc)
        await self.session.commit()
        await self.session.refresh(scan)
        return _serialize_scan(scan)

    async def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        result = await self.session.execute(select(ScanORM).where(ScanORM.id == scan_id))
        return _serialize_scan(result.scalar_one_or_none())

    async def get_scan_for_user(self, scan_id: str, user_id: str) -> dict[str, Any] | None:
        result = await self.session.execute(select(ScanORM).where(ScanORM.id == scan_id, ScanORM.user_id == user_id))
        return _serialize_scan(result.scalar_one_or_none())

    async def list_scans_for_user(self, user_id: str, limit: int = 20) -> list[dict[str, Any]]:
        result = await self.session.execute(
            select(ScanORM).where(ScanORM.user_id == user_id).order_by(desc(ScanORM.created_at)).limit(limit)
        )
        return [item for item in (_serialize_scan(scan) for scan in result.scalars().all()) if item is not None]

    async def summary_for_user(self, user_id: str) -> DashboardSummary:
        scans = await self.list_scans_for_user(user_id, limit=50)
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        recent: list[ScanHistoryItem] = []

        for scan in scans:
            vulnerabilities = scan.get("vulnerabilities", [])
            for finding in vulnerabilities:
                severity = finding.severity
                if severity in counts:
                    counts[severity] += 1

            recent.append(
                ScanHistoryItem(
                    id=scan["id"],
                    user_id=scan["user_id"],
                    target_url=scan["target_url"],
                    status=scan["status"],
                    progress=scan["progress"],
                    risk_score=scan["risk_score"],
                    risk_label=scan["risk_label"],
                    vulnerability_count=len(vulnerabilities),
                    created_at=scan["created_at"],
                    updated_at=scan["updated_at"],
                )
            )

        return DashboardSummary(
            total_scans=len(scans),
            critical_vulnerabilities=counts["critical"],
            high_vulnerabilities=counts["high"],
            medium_vulnerabilities=counts["medium"],
            low_vulnerabilities=counts["low"],
            recent_scans=recent[:5],
        )

    def to_detail(self, document: dict[str, Any]) -> ScanDetailResponse:
        return ScanDetailResponse(
            id=document["id"],
            user_id=document["user_id"],
            target_url=document["target_url"],
            status=document["status"],
            progress=document["progress"],
            risk_score=document["risk_score"],
            risk_label=document["risk_label"],
            vulnerabilities=document.get("vulnerabilities", []),
            created_at=document["created_at"],
            updated_at=document["updated_at"],
        )

    def to_history_item(self, document: dict[str, Any]) -> ScanHistoryItem:
        vulnerabilities = document.get("vulnerabilities", [])
        return ScanHistoryItem(
            id=document["id"],
            user_id=document["user_id"],
            target_url=document["target_url"],
            status=document["status"],
            progress=document["progress"],
            risk_score=document["risk_score"],
            risk_label=document["risk_label"],
            created_at=document["created_at"],
            updated_at=document["updated_at"],
            vulnerability_count=len(vulnerabilities),
        )

    async def count_scans_for_user(self, user_id: str) -> int:
        result = await self.session.execute(select(func.count()).select_from(ScanORM).where(ScanORM.user_id == user_id))
        return int(result.scalar_one() or 0)