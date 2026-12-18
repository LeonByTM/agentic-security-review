"""Renders the Streamlit app headlessly with streamlit.testing (no browser, no server)."""

from pathlib import Path

import pytest

st_testing = pytest.importorskip("streamlit.testing.v1")
APP = str(Path(__file__).resolve().parents[2] / "security_ui" / "app.py")


def test_app_renders_empty_state(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    at = st_testing.AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception
    assert any("Security Analysis Dashboard" in m.value for m in at.markdown)  # hero banner
    assert any("MOCK" in w.value for w in at.warning)


def test_app_pull_demo_and_scan(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    at = st_testing.AppTest.from_file(APP, default_timeout=120)
    at.run()
    pull = [b for b in at.button if "Pull latest code" in b.label][0]
    pull.click().run()
    assert not at.exception
    assert any("stat-l" in m.value and "Snapshot" in m.value for m in at.markdown)  # snapshot card
