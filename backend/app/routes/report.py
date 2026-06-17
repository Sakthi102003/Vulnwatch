from fastapi import APIRouter, Depends, HTTPException, Response, status

from ..db import ScanRepository
from ..dependencies import get_current_user, get_database
from ..reporting import generate_pdf_report

router = APIRouter(prefix="/report", tags=["report"])


@router.get("/{scan_id}/pdf")
async def download_pdf(scan_id: str, current_user=Depends(get_current_user), db=Depends(get_database)):
    repo = ScanRepository(db)
    scan = await repo.get_by_id(scan_id, str(current_user["_id"]))
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    pdf_bytes = generate_pdf_report(scan)
    filename = f"vulnwatch-report-{scan_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
