#!/usr/bin/env bash
# SEC-015 test PR: creates branch `test/sec015-planted-bug` with ONE planted, scanner-detectable bug in the
# folder the workflow reviews (examples/demo_invoice_app), commits it locally. Does NOT push.
set -eu
git rev-parse --is-inside-work-tree >/dev/null
if [ -n "$(git status --porcelain)" ]; then echo "working tree not clean: commit or stash first"; exit 1; fi
git switch -c test/sec015-planted-bug
cat > examples/demo_invoice_app/app/export.py <<'PY'
"""Invoice export (TEST PR for SEC-015: contains a deliberately planted command-injection bug)."""
import subprocess


def export_invoice_pdf(invoice_id: str, out_dir: str) -> str:
    """Render an invoice to PDF with an external tool. `invoice_id` comes from the request."""
    target = f"{out_dir}/invoice-{invoice_id}.pdf"
    subprocess.run(f"wkhtmltopdf http://localhost:5000/invoices/{invoice_id} {target}", shell=True, check=True)
    return target
PY
git add examples/demo_invoice_app/app/export.py
git commit -m "test(SEC-015): add invoice export with a planted command-injection bug"
echo "branch test/sec015-planted-bug created locally. Next: git push -u origin test/sec015-planted-bug"
