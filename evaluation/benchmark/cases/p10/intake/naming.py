import os
import re
import unicodedata

_DISALLOWED = re.compile(r"[^A-Za-z0-9._-]+")


def clean_upload_name(raw: str) -> str:
    name = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode("ascii")
    name = os.path.basename(name.replace("\\", "/"))
    name = _DISALLOWED.sub("_", name).strip("._")
    return name or "upload"
