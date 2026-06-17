from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status

from ..core.config import get_settings
from ..db import ScanRepository
from ..dependencies import get_current_user, get_database
from ..scanner import execute_scan
from ..schemas import DashboardSummary, ScanDetailResponse, ScanHistoryItem, ScanStartRequest, ScanStartResponse

router = APIRouter(prefix="/scan", tags=["scan"])


@router.post("/start", response_model=ScanStartResponse)
async def start_scan(
    payload: ScanStartRequest,
    background_tasks: BackgroundTasks,
    current_user=Depends(get_current_user),
    db=Depends(get_database),
):
    repo = ScanRepository(db)
    scan = await repo.create(str(current_user["_id"]), str(payload.target_url))
    settings = get_settings()
    background_tasks.add_task(execute_scan, str(scan["_id"]), str(payload.target_url), str(current_user["_id"]), repo, settings)
    return ScanStartResponse(
        id=str(scan["_id"]),
        status=scan["status"],
        progress=scan["progress"],
        target_url=scan["target_url"],
    )


@router.get("/summary", response_model=DashboardSummary)
async def summary(current_user=Depends(get_current_user), db=Depends(get_database)):
    repo = ScanRepository(db)
    return await repo.summary_for_user(str(current_user["_id"]))


@router.get("/history", response_model=list[ScanHistoryItem])
async def list_history(current_user=Depends(get_current_user), db=Depends(get_database)):
    repo = ScanRepository(db)
    scans = await repo.list_for_user(str(current_user["_id"]), limit=25)
    return [repo.to_history_item(scan) for scan in scans]


@router.get("/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(scan_id: str, current_user=Depends(get_current_user), db=Depends(get_database)):
    repo = ScanRepository(db)
    scan = await repo.get_by_id(scan_id, str(current_user["_id"]))
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return repo.to_detail(scan)
