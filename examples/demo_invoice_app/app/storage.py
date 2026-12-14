import os
from pathlib import Path

ATTACHMENT_DIR = "/srv/invoice-app/data/attachments"
REPORT_DIR = "/srv/invoice-app/data/reports"
TEMPLATE_DIR = "/srv/invoice-app/templates"
ALLOWED_TEMPLATES = {"standard.html", "compact.html"}


def read_attachment(filename: str) -> bytes:
    path = os.path.normpath(os.path.join(ATTACHMENT_DIR, filename))
    with open(path, "rb") as handle:
        return handle.read()


def read_report(filename: str) -> bytes:
    base = Path(REPORT_DIR).resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise PermissionError("report path outside report directory")
    return target.read_bytes()


def read_template(name: str) -> str:
    if name not in ALLOWED_TEMPLATES:
        raise ValueError("unknown template")
    with open(os.path.join(TEMPLATE_DIR, name), encoding="utf-8") as handle:
        return handle.read()
