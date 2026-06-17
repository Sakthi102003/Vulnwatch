from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response, status

from app.core.dependencies import get_current_user, get_database
from app.db.repositories import ScanRepository
from app.services.report import build_scan_pdf

router = APIRouter(prefix="/report", tags=["report"])


@router.get("/{scan_id}/pdf")
async def download_report(scan_id: str, current_user=Depends(get_current_user), database=Depends(get_database)):
    repository = ScanRepository(database)
    scan = await repository.get_scan_for_user(scan_id, current_user["id"])
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    pdf_buffer = build_scan_pdf(scan)
    filename = f"vulnwatch-report-{scan_id}.pdf"
    return Response(
        content=pdf_buffer.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
