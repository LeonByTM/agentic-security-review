import os
from pathlib import Path

TEMPLATE_ROOT = "/opt/docgen/templates"


def safe_join(root: str, name: str) -> str:
    return os.path.join(root, name.lstrip("/"))


def load_template(name: str) -> str:
    path = Path(safe_join(TEMPLATE_ROOT, name))
    return path.read_text(encoding="utf-8")
