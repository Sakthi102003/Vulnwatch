from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status

from app.core.dependencies import get_current_user, get_database
from app.db.repositories import ScanRepository
from app.schemas import DashboardSummary, ScanDetailResponse, ScanHistoryItem, ScanStartRequest, ScanStartResponse
from app.services.scanner import perform_scan, sanitize_target_url

router = APIRouter(prefix="/scan", tags=["scan"])


@router.post("/start", response_model=ScanStartResponse)
async def start_scan(payload: ScanStartRequest, background_tasks: BackgroundTasks, current_user=Depends(get_current_user), database=Depends(get_database)):
    try:
        normalized_url, _ = sanitize_target_url(payload.target_url)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    repository = ScanRepository(database)
    scan = await repository.create_scan(user_id=current_user["id"], target_url=normalized_url)
    background_tasks.add_task(perform_scan, scan["id"], normalized_url, database)
    return ScanStartResponse(**scan)


@router.get("/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(scan_id: str, current_user=Depends(get_current_user), database=Depends(get_database)):
    repository = ScanRepository(database)
    scan = await repository.get_scan_for_user(scan_id, current_user["id"])
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return ScanDetailResponse(**scan)


@router.get("/history", response_model=list[ScanHistoryItem])
async def history(current_user=Depends(get_current_user), database=Depends(get_database)):
    repository = ScanRepository(database)
    scans = await repository.list_scans_for_user(current_user["id"], limit=25)
    return [
        ScanHistoryItem(
            id=scan["id"],
            user_id=scan["user_id"],
            target_url=scan["target_url"],
            status=scan["status"],
            progress=scan["progress"],
            risk_score=scan["risk_score"],
            risk_label=scan["risk_label"],
            created_at=scan["created_at"],
            updated_at=scan["updated_at"],
            vulnerability_count=len(scan["vulnerabilities"]),
        )
        for scan in scans
    ]
