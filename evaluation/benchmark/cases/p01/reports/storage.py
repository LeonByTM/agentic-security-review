import os

from fastapi.responses import FileResponse

REPORTS_DIR = "/var/lib/reporting/files"


def report_response(stored_name: str, title: str) -> FileResponse:
    path = os.path.join(REPORTS_DIR, stored_name)
    return FileResponse(path, media_type="text/csv", filename=f"{title}.csv")
