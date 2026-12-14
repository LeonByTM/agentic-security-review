from pathlib import Path

from hashing import digest

ASSET_DIR = Path(__file__).parent / "static"
BUILD_ID = "2026.12"


def load_asset(name):
    allowed = {p.name: p for p in ASSET_DIR.glob("*.css")}
    path = allowed.get(name)
    return path.read_text() if path else None


def etag_for(content):
    return digest(BUILD_ID, content)
