import shutil
import zipfile
from pathlib import Path

from .archive_guard import member_target

CONTENT_ROOT = Path("/srv/lms/content")


def import_course_package(course_id: int, fileobj) -> list[str]:
    dest = CONTENT_ROOT / str(course_id)
    dest.mkdir(parents=True, exist_ok=True)
    written = []
    with zipfile.ZipFile(fileobj) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = member_target(dest, info.filename)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            written.append(info.filename)
    return written
