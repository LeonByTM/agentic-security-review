from fastapi import APIRouter, HTTPException

from .catalog import ReportCatalog
from .storage import report_response

router = APIRouter(prefix="/reports")
catalog = ReportCatalog()


@router.post("")
def create_report(payload: dict):
    entry = catalog.register(payload.get("title", "untitled"))
    return {"id": entry.id, "title": entry.title}


@router.get("/{report_id}/download")
def download_report(report_id: int):
    entry = catalog.get(report_id)
    if entry is None:
        raise HTTPException(status_code=404)
    return report_response(entry.stored_name, entry.title)
