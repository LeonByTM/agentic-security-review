from devtools import dashboard


def test_dashboard_renders_from_tickets(tmp_path):
    out = dashboard.write(tmp_path / "d.html")
    html = out.read_text()
    assert "Development dashboard" in html and "SEC-009" in html and "UI-003" in html
    assert "<script>" not in html  # no executable script; data block only


def test_dashboard_escapes_ticket_text(monkeypatch, tmp_path):
    from devtools import tickets as tk

    real = tk.load_tickets()
    real[0]["title"] = "<img src=x onerror=alert(1)>"
    monkeypatch.setattr(dashboard, "load_tickets", lambda: real)
    html = dashboard.render()
    assert "<img src=x" not in html and "&lt;img src=x" in html
