import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from security_agent.config import Settings  # noqa: E402
from security_agent.snapshot import remove_snapshot_dir, snapshot_local  # noqa: E402

DEMO = ROOT / "examples" / "demo_invoice_app"
DEV_CASES = ROOT / "evaluation" / "development" / "cases"


@pytest.fixture
def store(tmp_path):
    d = tmp_path / "store"
    yield d
    if d.exists():
        for child in d.iterdir():
            remove_snapshot_dir(child)


@pytest.fixture
def demo_snapshot(store):
    return snapshot_local(DEMO, store)


@pytest.fixture
def mock_settings():
    return Settings.from_env(env={}, provider="mock")


def has_tool(name: str) -> bool:
    from security_agent.scanners import _tool_path

    return _tool_path(name) is not None
