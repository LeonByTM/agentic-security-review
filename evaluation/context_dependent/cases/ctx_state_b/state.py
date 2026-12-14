import os
import pickle
import tempfile
from pathlib import Path

CACHE_DIR = Path(os.environ.get("REPORT_CACHE", "/var/lib/reports/cache"))


def dump_state(name, obj):
    CACHE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=CACHE_DIR)
    with os.fdopen(fd, "wb") as fh:
        pickle.dump(obj, fh)
    os.replace(tmp, CACHE_DIR / f"{name}.bin")


def load_state(name):
    path = CACHE_DIR / f"{name}.bin"
    if not path.is_file():
        return None
    with path.open("rb") as fh:
        return pickle.load(fh)
