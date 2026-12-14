"""Static, self-contained development dashboard generated from ticket JSON (DEV-004).

Read-only. All numbers are derived from project/tickets/*.json and local Git history.
"""

from __future__ import annotations

import html
import json
import subprocess
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .tickets import DONE, PROJECT, ROOT, blocked_tickets, load_chapters, load_tickets, progress, ready_tickets, validate

OUT = PROJECT / "dashboard.html"
COLORS = {"backlog": "#8b949e", "ready": "#2f81f7", "in_progress": "#d29922", "testing": "#a371f7",
          "review": "#db61a2", "completed": "#3fb950", "accepted": "#238636", "blocked": "#f85149"}


def recent_commits(n: int = 10) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "log", f"-{n}", "--pretty=%h %ad %s", "--date=short"],
                             capture_output=True, text=True, timeout=10)
        return out.stdout.strip().splitlines() if out.returncode == 0 else []
    except Exception:
        return []


def render() -> str:
    tickets = load_tickets()
    chapters = load_chapters()
    rep = validate(tickets, chapters)
    prog = progress(tickets)
    by_id = {t["id"]: t for t in tickets}
    e = html.escape
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    status_cells = "".join(
        f'<div class="stat"><span class="dot" style="background:{COLORS[s]}"></span>{e(s)}<b>{n}</b></div>'
        for s, n in prog["status_counts"].items())
    chap_html = []
    for c in chapters["chapters"]:
        rows = []
        for tid in c["tickets"]:
            t = by_id.get(tid)
            if not t:
                continue
            ev = "<br>".join(e(x) for x in t["verification"]["evidence"]) or "—"
            deps = ", ".join(f'<span class="{"ok" if by_id.get(d, {}).get("workflow_status") in DONE else "pending"}">{e(d)}</span>'
                             for d in t["dependencies"]) or "—"
            rows.append(
                f"<tr><td><b>{e(t['id'])}</b></td><td>{e(t['title'])}<div class='muted'>{e(t.get('notes', ''))}</div></td>"
                f"<td><span class='pill' style='background:{COLORS[t['workflow_status']]}'>{e(t['workflow_status'])}</span></td>"
                f"<td>{e(t['verification']['status'])}</td><td>{e(t['authorization']['state'])}</td>"
                f"<td>{e(t['priority'])}/{e(t['estimated_complexity'])}</td><td>{e(t['scope'])}</td><td>{deps}</td>"
                f"<td class='ev'>{ev}</td></tr>")
        done = sum(1 for tid in c["tickets"] if by_id.get(tid, {}).get("workflow_status") in DONE)
        chap_html.append(
            f"<details open><summary><b>Chapter {e(c['id'])} · {e(c['title'])}</b> "
            f"<span class='muted'>({e(c['scope'])}) — {done}/{len(c['tickets'])} verified complete</span></summary>"
            f"<p class='muted'>{e(c['objective'])}</p><table><thead><tr><th>ID</th><th>Title</th><th>Workflow</th>"
            f"<th>Verification</th><th>Authorization</th><th>Prio/Cx</th><th>Scope</th><th>Dependencies</th>"
            f"<th>Evidence</th></tr></thead><tbody>{''.join(rows)}</tbody></table></details>")
    commits = recent_commits()
    commit_html = "".join(f"<li><code>{e(c)}</code></li>" for c in commits) or "<li class='muted'>No Git history found (initialize a repository).</li>"
    ready = ", ".join(e(t["id"]) for t in ready_tickets(tickets)) or "none"
    blocked = ", ".join(e(t["id"]) for t in blocked_tickets(tickets)[:40]) or "none"
    warn_html = "".join(f"<li>{e(w)}</li>" for w in rep.warnings[:60])
    err_html = "".join(f"<li>{e(w)}</li>" for w in rep.errors) or "<li>none</li>"
    data = json.dumps(prog)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Development dashboard · Agentic Python Security Review</title>
<style>
:root {{ --bg:#0d1117; --fg:#e6edf3; --muted:#8b949e; --card:#161b22; --line:#30363d; }}
@media (prefers-color-scheme: light) {{ :root {{ --bg:#ffffff; --fg:#1f2328; --muted:#59636e; --card:#f6f8fa; --line:#d1d9e0; }} }}
body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; background:var(--bg); color:var(--fg); margin:24px; }}
h1 {{ margin:0 0 4px 0; font-size:22px; }} .muted {{ color:var(--muted); font-size:12px; }}
.grid {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap:12px; margin:16px 0; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px; }}
.card b {{ font-size:22px; display:block; }} .stat {{ display:inline-flex; align-items:center; gap:6px; margin-right:14px; }}
.stat b {{ margin-left:4px; }} .dot {{ width:10px; height:10px; border-radius:50%; display:inline-block; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; margin:8px 0 18px; }}
th, td {{ border-bottom:1px solid var(--line); padding:6px; text-align:left; vertical-align:top; }}
.pill {{ color:#fff; border-radius:10px; padding:1px 8px; font-size:12px; white-space:nowrap; }}
.ok {{ color:#3fb950; }} .pending {{ color:#d29922; }} .ev {{ font-size:11px; color:var(--muted); max-width:380px; }}
details {{ background:var(--card); border:1px solid var(--line); border-radius:8px; padding:10px 14px; margin-bottom:12px; }}
summary {{ cursor:pointer; }}
</style></head><body>
<h1>Development dashboard</h1>
<div class="muted">Generated {e(generated)} from project/tickets/*.json · read-only · regenerate with <code>python -m devtools dashboard</code></div>
<div class="grid">
<div class="card">Tickets<b>{prog['total']}</b><span class="muted">34 original + {prog['extension']} proposed UI extension</span></div>
<div class="card">Verified completed<b>{prog['verified_completed']}</b><span class="muted">ticket progress {prog['ticket_progress_pct']}%</span></div>
<div class="card">Complexity-weighted<b>{prog['complexity_weighted_pct']}%</b><span class="muted">estimate, not a measurement</span></div>
<div class="card">Owner-accepted<b>{prog['accepted']}</b><span class="muted">{prog['accepted_pct']}%</span></div>
<div class="card">Passed checks, awaiting review/acceptance<b>{prog['verification_passed_not_yet_completed']}</b><span class="muted">not counted as complete</span></div>
</div>
<div class="card">{status_cells}</div>
<p><b>Ready (dependencies completed):</b> {ready}<br><b>Waiting on dependencies / blocked:</b> {blocked}</p>
<p class="muted">Required {prog['required']} · optional {prog['optional']} · extension {prog['extension']} · required completed {prog['required_completed']}.
Runtime, token usage and costs: no orchestrator sessions recorded yet (DEV-006/DEV-009 planned).</p>
<h2>Validation</h2><div class="card"><b style="font-size:14px">Errors</b><ul>{err_html}</ul>
<b style="font-size:14px">Warnings ({len(rep.warnings)})</b><ul class="muted">{warn_html}</ul></div>
<h2>Chapters</h2>{''.join(chap_html)}
<h2>Recent commits</h2><ul>{commit_html}</ul>
<script type="application/json" id="progress-data">{html.escape(data)}</script>
</body></html>"""


def write(path: Path = OUT) -> Path:
    path.write_text(render())
    return path


def serve(port: int = 8765) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"serving development dashboard on http://127.0.0.1:{port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
