import os
import shutil

from .fsutil import safe_join

ATTACHMENT_ROOT = "/var/lib/notes/attachments"


def duplicate_attachment(notebook_id: str, source: str, target: str) -> str:
    notebook_dir = safe_join(ATTACHMENT_ROOT, notebook_id)
    src = safe_join(notebook_dir, source)
    dst = safe_join(notebook_dir, target)
    if os.path.exists(dst):
        raise FileExistsError(target)
    shutil.copy(src, dst)
    return os.path.basename(dst)
